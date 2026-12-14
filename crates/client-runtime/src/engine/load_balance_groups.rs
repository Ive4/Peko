//! Runtime lifecycle for cross-subscription load-balance groups, capability probing, and source hot-refresh.
use super::*;
use peko_client_core::api::{
    GroupHealthSnapshot, REQUIRED_CROSS_SUB_LB_CAPABILITIES, VersionCapabilities,
};
use peko_client_core::config::load_balance_groups::{
    CrossSubLoadBalanceGroup, GroupPreview, LB_SOURCE_DIR, SourceSnapshot, extract_source_snapshot,
    preview_group_with_policy, referencing_groups, source_provider_key, source_snapshot_relpath,
    validate_profile_groups,
};
use std::collections::{BTreeMap, BTreeSet};

pub(super) async fn probe_binary_capabilities(
    core: &std::path::Path,
) -> Result<VersionCapabilities> {
    let mut command = Engine::validation_for_core(core);
    command
        .arg("--capabilities")
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());
    let mut child = command.spawn().context("无法启动内核能力探测进程")?;
    let stdout = child.stdout.take().context("无法读取内核能力探测输出")?;
    let stderr = child.stderr.take().context("无法读取内核能力探测错误")?;
    let (status, out_bytes, err_bytes) = tokio::time::timeout(Duration::from_secs(10), async {
        tokio::try_join!(child.wait(), capture_output(stdout), capture_output(stderr))
    })
    .await
    .context("内核能力探测超时")??;

    if !status.success() {
        let stderr_text = String::from_utf8_lossy(&err_bytes);
        bail!(
            "当前 Meow 内核缺少跨订阅负载均衡能力（缺少 {}，--capabilities 探测返回 {status}：{}）。请升级内核后再使用该功能，最近一次成功应用的配置继续服务。",
            REQUIRED_CROSS_SUB_LB_CAPABILITIES.join("、"),
            stderr_text.trim()
        );
    }

    let parsed: VersionCapabilities = serde_json::from_slice(&out_bytes)
        .with_context(|| "当前 Meow 内核能力声明格式无效，缺少跨订阅负载均衡支持，请升级内核")?;
    let missing = parsed.missing_cross_sub_lb();
    ensure!(
        missing.is_empty(),
        "当前 Meow 内核版本（{}）缺少跨订阅负载均衡所需能力：{}。请升级内核，最近一次成功应用的配置继续服务。",
        parsed.version,
        missing.join("、")
    );
    Ok(parsed)
}

fn extract_source_snapshot_for_settings(
    profile: &Profile,
    raw: Option<&str>,
    settings: &Settings,
) -> SourceSnapshot {
    let merged_raw = raw.and_then(|text| {
        if !settings.merge_same_ip_protocols || profile.is_default() {
            return None;
        }
        let mut map = parse_profile(text).ok()?;
        let removed = peko_client_core::config::same_ip_merge::apply(
            &mut map,
            settings.merge_same_ip_match_domains,
            &settings.merge_same_ip_protocol_priority,
        )
        .ok()?;
        if removed == 0 {
            return None;
        }
        yaml_serde::to_string(&map).ok()
    });
    extract_source_snapshot(profile, merged_raw.as_deref().or(raw))
}

pub(super) fn load_snapshots_from_store(
    store: &Store,
    profiles: &[Profile],
    groups: &[CrossSubLoadBalanceGroup],
    settings: &Settings,
) -> BTreeMap<String, SourceSnapshot> {
    let mut needed = BTreeSet::new();
    for group in groups {
        for source_id in &group.sources {
            needed.insert(source_id.as_str());
        }
    }
    let profile_map: BTreeMap<&str, &Profile> = profiles
        .iter()
        .map(|profile| (profile.id.as_str(), profile))
        .collect();
    let mut snapshots = BTreeMap::new();
    for source_id in needed {
        let snapshot = if let Some(profile) = profile_map.get(source_id) {
            let raw = store
                .profile_path(source_id)
                .ok()
                .and_then(|path| read_profile(&path).ok());
            extract_source_snapshot_for_settings(profile, raw.as_deref(), settings)
        } else {
            SourceSnapshot {
                profile_id: source_id.to_owned(),
                label: source_id.to_owned(),
                updated: 0,
                leaf_yaml: "proxies: []\n".into(),
                leaf_names: Vec::new(),
                skipped_count: 0,
                error: Some("所选来源订阅已不存在或已被删除".into()),
            }
        };
        snapshots.insert(source_id.to_owned(), snapshot);
    }
    snapshots
}

pub(super) fn sync_source_files(
    runtime_dir: &std::path::Path,
    snapshots: &BTreeMap<String, SourceSnapshot>,
) -> Result<()> {
    if snapshots.is_empty() {
        return Ok(());
    }
    let dir = runtime_dir.join(LB_SOURCE_DIR);
    std::fs::create_dir_all(&dir)
        .with_context(|| format!("无法创建跨订阅负载均衡源目录：{}", dir.display()))?;
    for snapshot in snapshots.values() {
        if snapshot.error.is_some() {
            continue;
        }
        let target = runtime_dir
            .join(source_snapshot_relpath(&snapshot.profile_id).trim_start_matches("./"));
        atomic_write(&target, snapshot.leaf_yaml.as_bytes())?;
    }
    Ok(())
}

impl Engine {
    pub(super) fn in_private_sandbox(&self) -> bool {
        #[cfg(windows)]
        let windows_tun = self.windows_tun;
        #[cfg(not(windows))]
        let windows_tun = false;
        #[cfg(target_os = "macos")]
        let mac_tun = self.mac_tun.is_some();
        #[cfg(not(target_os = "macos"))]
        let mac_tun = false;
        windows_tun || mac_tun
    }

    pub(super) async fn ensure_lb_capabilities(
        &self,
        groups: &[CrossSubLoadBalanceGroup],
    ) -> Result<()> {
        if groups.is_empty() {
            return Ok(());
        }
        #[cfg(test)]
        if self.test_desktop.is_some() {
            return Ok(());
        }
        let core = self.core()?;
        probe_binary_capabilities(&core).await?;
        if self.running() {
            let live = self.api.version_capabilities().await.context(
                "运行中的 Meow 内核未返回能力声明，请重启核心升级至支持跨订阅负载均衡的版本",
            )?;
            let missing = live.missing_cross_sub_lb();
            ensure!(
                missing.is_empty(),
                "运行中的 Meow 内核（{}）缺少跨订阅负载均衡能力：{}，请升级并重启核心。",
                live.version,
                missing.join("、")
            );
        }
        Ok(())
    }

    pub fn preview_load_balance_group(
        &self,
        profile_id: &str,
        group: &CrossSubLoadBalanceGroup,
    ) -> Result<GroupPreview> {
        let (_, target_source) = self.rule_source(profile_id)?;
        let target_map = parse_profile(&target_source).ok();
        let group_slice = std::slice::from_ref(group);
        let snapshots =
            load_snapshots_from_store(&self.store, &self.profiles, group_slice, &self.settings);
        Ok(preview_group_with_policy(
            group,
            &snapshots,
            target_map.as_ref(),
            Some(self.settings.subscription_group_conflict_policy),
        ))
    }

    pub async fn save_profile_load_balance_groups(
        &mut self,
        profile_id: &str,
        groups: Vec<CrossSubLoadBalanceGroup>,
    ) -> Result<()> {
        if let Some(remote) = &self.remote {
            let _: serde_json::Value = remote
                .request(ControlCommand::LoadBalanceSave {
                    profile_id: profile_id.into(),
                    groups,
                })
                .await?;
            return Ok(());
        }
        self.settings.require_mutable()?;
        ensure!(
            self.profiles.iter().any(|profile| profile.id == profile_id),
            "目标配置不存在：{profile_id}"
        );

        let normalized: Vec<CrossSubLoadBalanceGroup> =
            groups.into_iter().map(|g| g.normalized()).collect();
        validate_profile_groups(&normalized)?;
        self.ensure_lb_capabilities(&normalized).await?;

        let snapshots =
            load_snapshots_from_store(&self.store, &self.profiles, &normalized, &self.settings);
        let raw = read_profile(&self.store.profile_path(profile_id)?)?;
        let extended = self
            .store
            .profile_extension_source(profile_id, &raw, &self.settings)?;
        let target_map = parse_profile(&extended)?;
        for group in &normalized {
            let preview = preview_group_with_policy(
                group,
                &snapshots,
                Some(&target_map),
                Some(self.settings.subscription_group_conflict_policy),
            );
            if let Some(error) = preview.error {
                bail!("跨订阅负载均衡组「{}」：{error}", group.name);
            }
            ensure!(
                preview.total_matched > 0,
                "跨订阅负载均衡组「{}」有效候选节点为 0",
                group.name
            );
        }

        let mut settings = self.settings.clone();
        if normalized.is_empty() {
            settings.load_balance_groups.remove(profile_id);
        } else {
            settings
                .load_balance_groups
                .insert(profile_id.to_owned(), normalized);
        }
        settings.validate()?;

        sync_source_files(&self.store.runtime(), &snapshots)?;
        let payload = self.profile_payload(&raw, &settings, profile_id)?;
        let mut transaction = crate::profile_transaction::Transaction::new(&self.store.root)?;
        transaction.stage(
            &self.store.root.join("settings.json"),
            &serde_json::to_vec_pretty(&settings)?,
        )?;
        let active = self.settings.active_profile.as_deref() == Some(profile_id);
        self.commit_profile(transaction, &payload, active.then_some(profile_id))
            .await?;
        self.settings = settings;
        self.invalidate_views();
        append(
            &self.logs,
            "[客户端] 跨订阅负载均衡策略组已校验、保存并应用；最近成功配置外未影响已有连接",
        );
        Ok(())
    }

    /// Hot-refresh scoped providers on the active profile when a non-active source
    /// subscription changes on disk, without disturbing unrelated connections or reloading
    /// unchanged policy groups in standard (non-sandboxed) mode.
    pub(super) async fn hot_refresh_active_lb_source(
        &mut self,
        updated_profile: &Profile,
        new_raw: &str,
    ) -> Result<()> {
        let Some(active_id) = self.settings.active_profile.clone() else {
            return Ok(());
        };
        if active_id == updated_profile.id {
            return Ok(());
        }
        let Some(groups) = self.settings.load_balance_groups.get(&active_id).cloned() else {
            return Ok(());
        };
        let matching_groups: Vec<&CrossSubLoadBalanceGroup> = groups
            .iter()
            .filter(|group| group.sources.iter().any(|src| src == &updated_profile.id))
            .collect();
        if matching_groups.is_empty() {
            return Ok(());
        }

        let snapshot =
            extract_source_snapshot_for_settings(updated_profile, Some(new_raw), &self.settings);
        if snapshot.error.is_some() {
            // Keep previously extracted lb-sources snapshot on transient unparseable snapshot.
            return Ok(());
        }
        let snapshots = BTreeMap::from([(updated_profile.id.clone(), snapshot)]);
        sync_source_files(&self.store.runtime(), &snapshots)?;

        if !self.running() {
            return Ok(());
        }

        let in_sandbox = self.in_private_sandbox();
        let leaf_yaml = snapshots[&updated_profile.id].leaf_yaml.clone();
        let mut refreshed = Vec::new();
        for group in &matching_groups {
            let provider_key = source_provider_key(group.id, &updated_profile.id);
            if in_sandbox {
                self.api
                    .refresh_proxy_provider_payload(&provider_key, &leaf_yaml)
                    .await
                    .with_context(|| {
                        format!(
                            "热更新跨订阅负载均衡组「{}」的来源「{}」失败",
                            group.name, updated_profile.name
                        )
                    })?;
            } else {
                self.api
                    .refresh_proxy_provider(&provider_key)
                    .await
                    .with_context(|| {
                        format!(
                            "热更新跨订阅负载均衡组「{}」的来源「{}」失败",
                            group.name, updated_profile.name
                        )
                    })?;
            }
            refreshed.push(group.name.as_str());
        }
        self.invalidate_views();
        append(
            &self.logs,
            format!(
                "[客户端] 来源订阅「{}」更新后已热刷新负载均衡组（{}），保留已有连接",
                updated_profile.name,
                refreshed.join("、")
            ),
        );
        Ok(())
    }

    pub(super) fn ensure_profile_unreferenced_by_lb(&self, id: &str) -> Result<()> {
        let refs: Vec<_> = referencing_groups(&self.settings, &self.profiles, id)
            .into_iter()
            .filter(|reference| reference.profile_id != id)
            .collect();
        if !refs.is_empty() {
            let listing: Vec<String> = refs
                .iter()
                .map(|r| format!("[{}] {}", r.profile_name, r.group_name))
                .collect();
            bail!(
                "以下跨订阅负载均衡组仍在使用该订阅，请先替换来源或移除对应组后再删除：{}",
                listing.join("；")
            );
        }
        Ok(())
    }

    pub async fn query_group_health(&self, group: &str) -> Result<Option<GroupHealthSnapshot>> {
        if let Some(remote) = &self.remote {
            return remote
                .request(ControlCommand::GroupHealth {
                    group: group.into(),
                })
                .await;
        }
        if !self.running() {
            return Ok(None);
        }
        self.api.group_health(group).await
    }

    pub async fn retest_group_health(
        &self,
        group: &str,
        source: Option<String>,
        member: Option<String>,
    ) -> Result<GroupHealthSnapshot> {
        if let Some(remote) = &self.remote {
            return remote
                .request(ControlCommand::GroupHealthRetest {
                    group: group.into(),
                    source,
                    member,
                })
                .await;
        }
        ensure!(self.running(), "请先启动内核后再复测负载均衡组健康状态");
        self.api
            .retest_group_health(group, source.as_deref().zip(member.as_deref()))
            .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::test_support::fixture;
    use peko_client_core::config::load_balance_groups::LbStrategy;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use uuid::Uuid;

    fn test_profile(id: &str, name: &str) -> Profile {
        Profile {
            id: id.into(),
            name: name.into(),
            source: "https://example.invalid/sub.yaml".into(),
            updated: 1700000000,
            usage: None,
            builtin: false,
            age_secret_key: None,
        }
    }

    #[tokio::test]
    async fn delete_profile_rejects_when_referenced_by_cross_sub_lb_group() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::at(dir.path().to_path_buf()).unwrap();
        let mut engine = fixture(store.clone());
        let src_id = Uuid::from_u128(1).to_string();
        let dst_id = Uuid::from_u128(2).to_string();
        engine.profiles = vec![
            test_profile(&src_id, "源订阅 A"),
            test_profile(&dst_id, "目标配置 B"),
        ];
        std::fs::write(
            store.profile_path(&src_id).unwrap(),
            "proxies:\n  - {name: 香港 01, type: direct}\n",
        )
        .unwrap();
        std::fs::write(
            store.profile_path(&dst_id).unwrap(),
            "proxies:\n  - {name: Direct, type: direct}\nrules:\n  - MATCH,Direct\n",
        )
        .unwrap();
        engine.settings.load_balance_groups.insert(
            dst_id.clone(),
            vec![CrossSubLoadBalanceGroup {
                id: Uuid::from_u128(99),
                name: "香港均衡".into(),
                sources: vec![src_id.clone()],
                ..Default::default()
            }],
        );
        let err = engine.delete_profile(&src_id).await.unwrap_err();
        let text = format!("{err:#}");
        assert!(text.contains("目标配置 B"), "{text}");
        assert!(text.contains("香港均衡"), "{text}");
    }

    #[tokio::test]
    async fn source_refresh_hot_updates_scoped_provider_without_full_reload() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let seen_requests = Arc::new(Mutex::new(Vec::<String>::new()));
        let seen_clone = Arc::clone(&seen_requests);
        let server = tokio::spawn(async move {
            for _ in 0..2 {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let mut buf = [0u8; 4096];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                if n == 0 {
                    continue;
                }
                let head = String::from_utf8_lossy(&buf[..n])
                    .lines()
                    .next()
                    .unwrap_or_default()
                    .to_owned();
                seen_clone.lock().unwrap().push(head);
                let _ = sock
                    .write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                    .await;
            }
        });

        let dir = tempfile::tempdir().unwrap();
        let store = Store::at(dir.path().to_path_buf()).unwrap();
        let mut engine = fixture(store.clone());
        engine.settings.controller_port = port;
        engine.api = Api::new(&engine.settings).unwrap();
        engine.test_desktop = Some(crate::engine::test_support::DesktopController {
            qualified: true,
            running: Some(true),
            #[cfg(target_os = "linux")]
            start: None,
            system_proxy: Default::default(),
            validate: |_| Ok(()),
            validate_hook: None,
        });
        let src_id = Uuid::from_u128(1).to_string();
        let active_id = Uuid::from_u128(2).to_string();
        let src_profile = test_profile(&src_id, "Airport A");
        let active_profile = test_profile(&active_id, "Main");
        engine.profiles = vec![src_profile.clone(), active_profile];
        engine.settings.active_profile = Some(active_id.clone());
        let group_id = Uuid::from_u128(42);
        engine.settings.load_balance_groups.insert(
            active_id,
            vec![CrossSubLoadBalanceGroup {
                id: group_id,
                name: "香港均衡".into(),
                sources: vec![src_id.clone()],
                ..Default::default()
            }],
        );
        let new_raw = "proxies:\n  - {name: 香港 01, type: http, server: 1.1.1.1, port: 80}\n";
        engine
            .hot_refresh_active_lb_source(&src_profile, new_raw)
            .await
            .unwrap();
        let written = std::fs::read_to_string(
            store
                .runtime()
                .join(source_snapshot_relpath(&src_id).trim_start_matches("./")),
        )
        .unwrap();
        assert!(written.contains("香港 01"), "{written}");

        drop(server);
        let expected_key = source_provider_key(group_id, &src_id);
        let reqs = seen_requests.lock().unwrap().clone();
        assert_eq!(reqs.len(), 1);
        assert!(
            reqs[0].starts_with(&format!("PUT /providers/proxies/{expected_key}")),
            "{reqs:?}"
        );
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn sandboxed_windows_tun_hot_updates_inline_provider_without_full_reload() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let seen_requests = Arc::new(Mutex::new(Vec::<String>::new()));
        let seen_clone = Arc::clone(&seen_requests);
        let server = tokio::spawn(async move {
            for _ in 0..2 {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let mut buf = [0u8; 4096];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                if n == 0 {
                    continue;
                }
                let raw = String::from_utf8_lossy(&buf[..n]).into_owned();
                seen_clone.lock().unwrap().push(raw);
                let _ = sock
                    .write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                    .await;
            }
        });

        let dir = tempfile::tempdir().unwrap();
        let store = Store::at(dir.path().to_path_buf()).unwrap();
        let mut engine = fixture(store.clone());
        engine.windows_tun = true;
        engine.settings.controller_port = port;
        engine.api = Api::new(&engine.settings).unwrap();
        engine.test_desktop = Some(crate::engine::test_support::DesktopController {
            qualified: true,
            running: Some(true),
            system_proxy: Default::default(),
            validate: |_| Ok(()),
            validate_hook: None,
        });
        let src_id = Uuid::from_u128(1).to_string();
        let active_id = Uuid::from_u128(2).to_string();
        let src_profile = test_profile(&src_id, "Airport A");
        let active_profile = test_profile(&active_id, "Main");
        engine.profiles = vec![src_profile.clone(), active_profile];
        engine.settings.active_profile = Some(active_id.clone());
        let group_id = Uuid::from_u128(42);
        engine.settings.load_balance_groups.insert(
            active_id,
            vec![CrossSubLoadBalanceGroup {
                id: group_id,
                name: "香港均衡".into(),
                sources: vec![src_id.clone()],
                ..Default::default()
            }],
        );
        let new_raw = "proxies:\n  - {name: 香港 01, type: http, server: 1.1.1.1, port: 80}\n";
        engine
            .hot_refresh_active_lb_source(&src_profile, new_raw)
            .await
            .unwrap();

        drop(server);
        let expected_key = source_provider_key(group_id, &src_id);
        let reqs = seen_requests.lock().unwrap().clone();
        assert_eq!(reqs.len(), 1);
        assert!(
            reqs[0].starts_with(&format!("PUT /providers/proxies/{expected_key}")),
            "{reqs:?}"
        );
        assert!(reqs[0].contains("\"payload\""), "{reqs:?}");
        assert!(
            reqs[0].contains("香港 01") || reqs[0].contains("\\u9999\\u6e2f 01"),
            "{reqs:?}"
        );
    }

    #[tokio::test]
    async fn real_meow_binary_capabilities_and_emitted_config_validate_when_provided() {
        let Some(meow_bin) = std::env::var_os("MEOW_TEST_BIN") else {
            return;
        };
        let meow_path = std::path::PathBuf::from(meow_bin);
        let caps = probe_binary_capabilities(&meow_path).await.unwrap();
        assert!(caps.supports_cross_sub_lb(), "{caps:?}");

        let dir = tempfile::tempdir().unwrap();
        let store = Store::at(dir.path().to_path_buf()).unwrap();
        let mut engine = fixture(store.clone());
        let src_a = Uuid::from_u128(1).to_string();
        let src_b = Uuid::from_u128(2).to_string();
        let target_id = Uuid::from_u128(3).to_string();
        engine.profiles = vec![
            test_profile(&src_a, "Airport A"),
            test_profile(&src_b, "Airport B"),
            test_profile(&target_id, "Target Main"),
        ];
        store.save_profiles(&engine.profiles).unwrap();
        std::fs::write(
            store.profile_path(&src_a).unwrap(),
            "proxies:\n  - {name: 香港 01, type: http, server: 127.0.0.1, port: 18001}\n  - {name: 到期提示, type: http, server: 127.0.0.1, port: 18002}\n",
        )
        .unwrap();
        std::fs::write(
            store.profile_path(&src_b).unwrap(),
            "proxies:\n  - {name: 香港 01, type: http, server: 127.0.0.1, port: 18003}\n",
        )
        .unwrap();
        let target_yaml = "proxies:\n  - {name: Main-01, type: http, server: 127.0.0.1, port: 18000}\nproxy-groups:\n  - {name: Existing-All, type: select, include-all: true}\nrules:\n  - DOMAIN-SUFFIX,example.com,香港均衡\n  - MATCH,Existing-All\n";
        std::fs::write(store.profile_path(&target_id).unwrap(), target_yaml).unwrap();

        engine.settings.load_balance_groups.insert(
            target_id.clone(),
            vec![CrossSubLoadBalanceGroup {
                id: Uuid::from_u128(99),
                name: "香港均衡".into(),
                sources: vec![src_a, src_b],
                include_filter: "香港|HK".into(),
                exclude_filter: "到期|剩余流量".into(),
                strategy: LbStrategy::Random,
                ..Default::default()
            }],
        );
        let payload = engine
            .profile_payload(target_yaml, &engine.settings, &target_id)
            .unwrap();
        let (status, stdout, stderr) = Engine::run_validation(
            Engine::validation_for_core(&meow_path),
            &payload.ordinary,
            &store.runtime(),
            &store.runtime(),
        )
        .await
        .unwrap();
        assert!(
            status.success(),
            "meow -t failed ({status}):\n{}\n{}",
            String::from_utf8_lossy(&stdout),
            String::from_utf8_lossy(&stderr)
        );
    }
}
