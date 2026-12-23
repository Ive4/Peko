use super::*;

impl Engine {
    pub async fn recover_unreachable_shared(
        shared: &Arc<tokio::sync::Mutex<Self>>,
    ) -> Result<Option<String>> {
        Self::recover_unreachable_cancellable(shared, None).await
    }

    pub(crate) async fn recover_unreachable_cancellable(
        shared: &Arc<tokio::sync::Mutex<Self>>,
        mut disconnected: Option<tokio::sync::watch::Receiver<bool>>,
    ) -> Result<Option<String>> {
        let (mut job, api, settings, child, revision) = {
            let engine = shared.lock().await;
            if let Some(remote) = engine.remote.clone() {
                drop(engine);
                let result = remote.request(ControlCommand::RecoverUnreachable).await?;
                let mut engine = shared.lock().await;
                engine.apply_meta(remote.request(ControlCommand::Meta).await?)?;
                return Ok(result);
            }
            if !engine.running()
                || engine.settings.claude_protection.is_some()
                || engine.settings.proxy_selection().is_off()
            {
                return Ok(None);
            }
            (
                engine.unreachable_recovery.begin("正在确认全部节点状态")?,
                engine.api.clone(),
                serde_json::to_value(&engine.settings)?,
                engine.network_core(),
                engine.view_revision(),
            )
        };
        let is_current = |engine: &Self| -> Result<bool> {
            Ok(engine.running()
                && engine.network_core() == child
                && engine.view_revision() == revision
                && serde_json::to_value(&engine.settings)? == settings
                && engine.settings.claude_protection.is_none())
        };
        if !confirm_unreachable_step(&mut job, &api, &mut disconnected).await? {
            return Ok(None);
        }
        let refreshed = {
            let mut engine = shared.lock().await;
            job.ensure_current(&disconnected)?;
            if !is_current(&engine)? {
                return Ok(None);
            }
            if !engine.is_remote()
                && engine
                    .last_unreachable_refresh
                    .is_none_or(|at| at.elapsed() >= Duration::from_secs(60))
            {
                engine.last_unreachable_refresh = Some(Instant::now());
                append(
                    &engine.logs,
                    "[客户端] 全部节点不可达，正在尝试刷新内核网络与 DNS 缓存",
                );
                match engine.refresh_network().await {
                    Ok(()) => true,
                    Err(error) => {
                        engine.record_failure(&format!(
                            "全部节点不可达时刷新内核网络失败：{error:#}"
                        ));
                        false
                    }
                }
            } else {
                false
            }
        };
        if refreshed && !confirm_unreachable_step(&mut job, &api, &mut disconnected).await? {
            let engine = shared.lock().await;
            job.ensure_current(&disconnected)?;
            if !is_current(&engine)? {
                return Ok(None);
            }
            append(&engine.logs, "[客户端] 刷新内核网络与 DNS 后节点已恢复可达");
            return Ok(None);
        }
        let engine = shared.lock().await;
        job.ensure_current(&disconnected)?;
        if !is_current(&engine)? {
            return Ok(None);
        }
        let message = unreachable_notice(engine.settings.proxy_selection());
        append(
            &engine.logs,
            format!("[客户端] 全部节点经两个独立目标复测仍不可达；{message}"),
        );
        Ok(Some(message.into()))
    }

    pub(crate) fn network_core(&self) -> Option<u32> {
        if self.is_remote() {
            return None;
        }
        self.child.as_ref().and_then(Child::id)
    }

    pub(crate) async fn network_changed(&mut self, routes: platform::network::Snapshot) {
        if !self.network_monitor.observe(routes, Instant::now()) {
            return;
        }
        if super::protection_pauses_network(&self.settings) {
            append(
                &self.logs,
                "[客户端] Claude 保护期间网络发生变化，已暂停自动刷新内核出站与 DNS",
            );
            #[cfg(target_os = "linux")]
            if let Err(error) = self.check_protection_tun_routes().await {
                self.record_failure(&format!(
                    "网络变化后 Claude 保护的 TUN 覆盖不完整：{error:#}"
                ));
            }
            self.network_monitor.finish(true, Instant::now());
            return;
        }
        append(
            &self.logs,
            "[客户端] 网络已恢复或默认路由已变化，正在刷新内核出站与 DNS",
        );
        let result = self.refresh_network().await;
        self.network_monitor.finish(result.is_ok(), Instant::now());
        match result {
            Ok(()) => append(
                &self.logs,
                "[客户端] 网络刷新完成，已刷新出站与 DNS 并清理旧连接；目标服务是否可用仍需检查",
            ),
            Err(error) => self.record_failure(&format!(
                "网络恢复未完成，将退避重试；保留原订阅与设置：{error:#}"
            )),
        }
    }

    pub(crate) async fn recover_network(&mut self) -> Result<()> {
        anyhow::ensure!(self.running() && !self.is_remote(), "当前用户内核未运行");
        append(&self.logs, "[客户端] 正在手动刷新内核出站与 DNS");
        match self.refresh_network().await {
            Ok(()) => {
                append(
                    &self.logs,
                    "[客户端] 手动网络刷新完成；目标服务是否可用仍需检查",
                );
                Ok(())
            }
            Err(error) => {
                self.record_failure(&format!("手动网络刷新未完成：{error:#}"));
                Err(error.context("网络刷新未完成，部分步骤可能已经生效，请检查状态"))
            }
        }
    }

    async fn refresh_network(&mut self) -> Result<()> {
        let path = self.store.runtime().join("config.yaml");
        let live: ConfigStatus = self.api.get("configs").await?;
        #[cfg(windows)]
        let tailscale_changed = self.refresh_windows_tailscale().await;
        #[cfg(windows)]
        if live.tun.enable {
            self.log_windows_tailscale_notices(false);
        }
        #[cfg(not(windows))]
        let tailscale_changed = false;
        let saved = read_runtime_config(&path);
        let confirmed = self
            .runtime_receipt()
            .zip(saved.as_ref().ok())
            .filter(|(receipt, yaml)| receipt.matches(yaml));
        let (payload, changed, rules) = if let Some((receipt, _)) = confirmed
            && !tailscale_changed
        {
            let (payload, changed) = self.refresh_network_config(saved?)?;
            (payload, changed, receipt.rules())
        } else {
            let id = self
                .settings
                .active_profile
                .as_deref()
                .context("请选择订阅")?;
            let raw = read_profile(&self.store.profile_path(id)?)?;
            let candidate = self.profile_payload(&raw, &self.settings, id)?;
            let next = live_yaml(
                candidate.selected(&live.mode, live.tun.enable),
                &live.mode,
                live.tun.enable,
            )?;
            self.validate(&next).await?;
            (next, true, candidate.receipt(&live.mode, live.tun.enable))
        };
        self.set_runtime_receipt(None);
        self.advance_request_diagnostics_generation();
        self.api.refresh_network(&payload).await?;
        self.healthy().await?;
        self.check_application_ingress(&live.mode, live.tun.enable)
            .await?;
        #[cfg(target_os = "linux")]
        {
            let config: Value = self.api.get("configs").await?;
            if config["tun"]["enable"] == true {
                self.check_tun_routes(&config, self.settings.claude_protection.is_some())
                    .await?;
            }
        }
        if changed {
            atomic_write(&path, payload.as_bytes())?;
        }
        self.set_runtime_receipt(Some(RuntimeReceipt::new(&payload, rules)));
        self.last_totals = None;
        self.node_root.lock().expect("header route lock").take();
        Ok(())
    }

    fn refresh_network_config(&self, payload: String) -> Result<(String, bool)> {
        if self.settings.claude_protection.is_some() {
            return Ok((payload, false));
        }
        let id = self
            .settings
            .active_profile
            .as_deref()
            .context("请选择订阅")?;
        let raw = read_profile(&self.store.profile_path(id)?)?;
        let candidate = rule_sets::parse_payload(
            &self.profile_payload(&raw, &self.settings, id)?.ordinary,
            payload.starts_with(peko_client_core::config::rule_sets::MANAGED_HEADER),
        )?;
        let managed = payload.starts_with(peko_client_core::config::rule_sets::MANAGED_HEADER);
        let mut current = rule_sets::parse_payload(&payload, managed)?;
        let mut changed = false;
        let dns = crate::config::DNS_UPSTREAM_FIELDS
            .iter()
            .copied()
            .chain(["fake-ip-range6"])
            .map(|key| ("dns", key));
        for (section, key) in [("tun", "inet6-address")].into_iter().chain(dns) {
            if current[section][key] == candidate[section][key] {
                continue;
            }
            if candidate[section][key].is_null() {
                if let Some(map) = current[section].as_mapping_mut() {
                    map.remove(key);
                }
            } else {
                current[section][key] = candidate[section][key].clone();
            }
            changed = true;
        }
        if changed {
            Ok((rule_sets::emit_payload(&current, managed)?, true))
        } else {
            Ok((payload, false))
        }
    }
}

pub(crate) fn unreachable_notice(selection: ProxySelection) -> &'static str {
    let selection = selection.normalized();
    if selection.tun && selection.uses_system_proxy() {
        "全部节点不可达，TUN 与系统代理仍开启。请更换节点；更新失败后会自动尝试直连。"
    } else if selection.tun {
        "全部节点不可达，TUN 仍开启。请更换节点；更新失败后会自动尝试直连。"
    } else {
        "全部节点不可达，系统代理仍开启。请更换节点；更新失败后会自动尝试直连。"
    }
}

async fn confirm_unreachable_step(
    job: &mut super::downloads::UpdateJob,
    api: &Api,
    disconnected: &mut Option<tokio::sync::watch::Receiver<bool>>,
) -> Result<bool> {
    job.download(
        async {
            tokio::time::timeout(
                Duration::from_secs(120),
                api.confirm_all_nodes_unreachable(),
            )
            .await
            .context("全部节点复测超时，已保留网络设置")?
        },
        disconnected,
    )
    .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};

    #[tokio::test]
    async fn recover_unreachable_refreshes_network_then_respects_cooldown() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::at(dir.path().to_path_buf()).unwrap();
        let mut engine = test_support::fixture(store.clone());

        let id = uuid::Uuid::new_v4().to_string();
        let raw = "proxies:\n  - name: NodeA\n    type: ss\n    server: 198.51.100.1\n    port: 443\n    cipher: aes-128-gcm\n    password: secret\nproxy-groups:\n  - name: Proxy\n    type: select\n    proxies:\n      - NodeA\nrules:\n  - MATCH,Proxy\n";
        std::fs::write(store.profile_path(&id).unwrap(), raw).unwrap();
        engine.settings.active_profile = Some(id.clone());
        engine.settings.proxy_mode = ProxyMode::Tun;

        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .unwrap();
        engine.settings.controller_port = listener.local_addr().unwrap().port();
        engine.api = Api::new(&engine.settings).unwrap();
        engine.test_desktop = Some(test_support::DesktopController {
            qualified: true,
            running: Some(true),
            #[cfg(target_os = "linux")]
            start: None,
            system_proxy: Default::default(),
            validate: |_| Ok(()),
            validate_hook: None,
        });

        let payload = engine.profile_payload(raw, &engine.settings, &id).unwrap();
        let yaml = live_yaml(payload.selected("rule", false), "rule", false).unwrap();
        std::fs::write(store.runtime().join("config.yaml"), &yaml).unwrap();
        engine.set_runtime_receipt(Some(RuntimeReceipt::new(
            &yaml,
            payload.receipt("rule", false),
        )));

        let recovered = Arc::new(AtomicBool::new(false));
        let reloads = Arc::new(AtomicUsize::new(0));
        let dns_flushes = Arc::new(AtomicUsize::new(0));
        let connections_closed = Arc::new(AtomicUsize::new(0));

        let server_recovered = recovered.clone();
        let server_reloads = reloads.clone();
        let server_flushes = dns_flushes.clone();
        let server_closed = connections_closed.clone();
        let server = tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let recovered = server_recovered.clone();
                let reloads = server_reloads.clone();
                let dns_flushes = server_flushes.clone();
                let connections_closed = server_closed.clone();
                tokio::spawn(async move {
                    let mut stream = BufReader::new(stream);
                    let mut request_line = String::new();
                    if stream.read_line(&mut request_line).await.unwrap_or(0) == 0 {
                        return;
                    }
                    let mut content_length = 0usize;
                    loop {
                        let mut line = String::new();
                        if stream.read_line(&mut line).await.unwrap_or(0) == 0
                            || line.trim().is_empty()
                        {
                            break;
                        }
                        if let Some((name, value)) = line.split_once(':')
                            && name.trim().eq_ignore_ascii_case("content-length")
                        {
                            content_length = value.trim().parse().unwrap_or(0);
                        }
                    }
                    if content_length > 0 {
                        let mut body = vec![0u8; content_length];
                        let _ = stream.read_exact(&mut body).await;
                    }

                    let mut parts = request_line.split_whitespace();
                    let method = parts.next().unwrap_or("");
                    let target = parts.next().unwrap_or("");
                    let path = target.split('?').next().unwrap_or(target);

                    let (status, body) = match (method, path) {
                        ("GET", "/version") => ("200 OK", "{\"version\":\"test\"}".to_owned()),
                        ("GET", "/configs") => (
                            "200 OK",
                            "{\"mode\":\"rule\",\"tun\":{\"enable\":false}}".to_owned(),
                        ),
                        ("GET", "/proxies") => (
                            "200 OK",
                            "{\"proxies\":{\"Proxy\":{\"name\":\"Proxy\",\"type\":\"Selector\",\"now\":\"NodeA\",\"all\":[\"NodeA\"]},\"NodeA\":{\"name\":\"NodeA\",\"type\":\"Shadowsocks\",\"history\":[]}}}".to_owned(),
                        ),
                        ("GET", "/providers/proxies") => {
                            ("200 OK", "{\"providers\":{}}".to_owned())
                        }
                        ("GET", p) if p.starts_with("/proxies/") && p.ends_with("/delay") => {
                            let delay = if recovered.load(Ordering::Acquire) {
                                42
                            } else {
                                0
                            };
                            ("200 OK", format!("{{\"delay\":{delay}}}"))
                        }
                        ("PUT", "/configs") => {
                            reloads.fetch_add(1, Ordering::AcqRel);
                            ("204 No Content", String::new())
                        }
                        ("PUT", p) if p.starts_with("/proxies/") => {
                            ("204 No Content", String::new())
                        }
                        ("POST", "/cache/dns/flush") => {
                            dns_flushes.fetch_add(1, Ordering::AcqRel);
                            ("204 No Content", String::new())
                        }
                        ("DELETE", "/connections") => {
                            connections_closed.fetch_add(1, Ordering::AcqRel);
                            recovered.store(true, Ordering::Release);
                            ("204 No Content", String::new())
                        }
                        _ => ("404 Not Found", "{}".to_owned()),
                    };

                    let response = format!(
                        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = stream.into_inner().write_all(response.as_bytes()).await;
                });
            }
        });

        let shared = Arc::new(tokio::sync::Mutex::new(engine));
        let first = Engine::recover_unreachable_shared(&shared).await.unwrap();
        assert_eq!(first, None);
        assert_eq!(reloads.load(Ordering::Acquire), 1);
        assert_eq!(dns_flushes.load(Ordering::Acquire), 1);
        assert_eq!(connections_closed.load(Ordering::Acquire), 1);

        recovered.store(false, Ordering::Release);
        let second = Engine::recover_unreachable_shared(&shared).await.unwrap();
        assert!(second.is_some());
        assert_eq!(reloads.load(Ordering::Acquire), 1);
        assert_eq!(dns_flushes.load(Ordering::Acquire), 1);

        server.abort();
    }
}
