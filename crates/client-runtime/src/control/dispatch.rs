use super::*;
use crate::{
    config::read_profile,
    engine::{Engine, downloads::SubscriptionImport},
};
use anyhow::Result;
use peko_client_core::api::HistoryQuery;
use peko_client_core::subscription::AgeKeyUpdate;
use serde_json::json;
use std::sync::Arc;
use tokio::sync::Mutex;
use tokio::sync::watch;

#[cfg(any(windows, target_os = "macos"))]
pub(crate) async fn prepare_update_handoff<'a, S, F, Fut, C>(
    shared: &'a Arc<Mutex<Engine>>,
    job: &crate::engine::downloads::UpdateJob,
    disconnected: &Option<watch::Receiver<bool>>,
    prereleases: bool,
    prepare: F,
    cancel: C,
) -> Result<(tokio::sync::MutexGuard<'a, Engine>, S)>
where
    F: FnOnce(u32, bool, std::path::PathBuf) -> Fut,
    Fut: std::future::Future<Output = Result<S>>,
    C: FnOnce(&S) -> Result<()>,
{
    let (gui, parent, data_dir) = {
        let engine = shared.lock().await;
        job.ensure_current(disconnected)?;
        engine.settings.require_mutable()?;
        anyhow::ensure!(
            engine.settings.update_prereleases == prereleases,
            "更新通道已改变，请重新检查更新"
        );
        let gui = super::gui_pid(&engine.store)?;
        (
            gui,
            gui.unwrap_or_else(std::process::id),
            engine.store.root.clone(),
        )
    };
    let session = prepare(parent, gui.is_some(), data_dir).await?;
    let engine = shared.lock().await;
    if let Err(error) = (|| -> Result<()> {
        job.ensure_current(disconnected)?;
        engine.settings.require_mutable()?;
        anyhow::ensure!(
            engine.settings.update_prereleases == prereleases,
            "更新通道已改变，请重新检查更新"
        );
        anyhow::ensure!(
            super::gui_pid(&engine.store)? == gui,
            "桌面客户端已变化，请重新执行更新"
        );
        Ok(())
    })() {
        if let Err(cancel_error) = cancel(&session) {
            return Err(error.context(format!("取消更新交接失败（{cancel_error:#}）")));
        }
        return Err(error);
    }
    Ok((engine, session))
}

pub(crate) fn meta(engine: &Engine, owner: Owner) -> Result<Meta> {
    Ok(Meta {
        desktop_application_rules_document: true,
        application_capture: engine.application_capture_state(),
        view_revision: engine.view_revision(),
        request_diagnostics_enabled: engine.request_diagnostics_enabled(),
        request_diagnostics_unconfirmed: engine.request_diagnostics_unconfirmed(),
        measurements: engine.api.measurement_diagnostics(),
        controller_timeouts: engine.controller_timeout_diagnostics(),
        settings: engine.settings.clone(),
        profiles: engine.profiles.clone(),
        geo: engine.geo_manifest.clone(),
        running: engine.running(),
        version: crate::VERSION.into(),
        owner,
        executable: std::env::current_exe()?,
    })
}

async fn start(engine: &mut Engine) -> Result<()> {
    if !engine.running() {
        engine.settings.require_mutable()?;
        engine.start_with_proxy_mode().await?;
    }
    Ok(())
}

async fn change_rule(
    engine: &mut Engine,
    id: &str,
    document: crate::rule_manager::Document,
    change: RuleChange,
) -> Result<()> {
    let mut draft =
        (*crate::rule_manager::ProfileRules::for_profile(&engine.settings, id, document.builtin))
            .clone();
    change.apply_for(&document, &mut draft, engine.settings.geo_source)?;
    engine.save_profile_rules(id, draft).await
}

pub(super) async fn execute(
    shared: &Arc<Mutex<Engine>>,
    operation: Command,
    owner: Owner,
    disconnected: Option<watch::Receiver<bool>>,
) -> Result<Payload> {
    execute_boxed(shared, operation, owner, disconnected).await
}

#[inline(never)]
fn execute_boxed<'a>(
    shared: &'a Arc<Mutex<Engine>>,
    operation: Command,
    owner: Owner,
    disconnected: Option<watch::Receiver<bool>>,
) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<Payload>> + Send + 'a>> {
    Box::pin(execute_inner(shared, operation, owner, disconnected))
}

#[inline(never)]
fn dispatch_doctor<'a>(
    shared: &'a Arc<Mutex<Engine>>,
    operation: Command,
) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<Payload>> + Send + 'a>> {
    Box::pin(async move {
        let (data_root, explicit_resources) = {
            let engine = shared.lock().await;
            (
                engine.store.root.clone(),
                Some(engine.resources_dir().to_path_buf()),
            )
        };
        match operation {
            Command::DoctorRun { options } => json_payload(
                crate::doctor::run(crate::doctor::DoctorContext {
                    data_root,
                    explicit_resources,
                    options,
                })
                .await,
            ),
            Command::DoctorFix { options, request } => json_payload(
                crate::doctor::fix(
                    crate::doctor::DoctorContext {
                        data_root,
                        explicit_resources,
                        options,
                    },
                    request,
                )
                .await,
            ),
            _ => unreachable!("dispatch_doctor only handles DoctorRun and DoctorFix"),
        }
    })
}

async fn execute_inner(
    shared: &Arc<Mutex<Engine>>,
    operation: Command,
    owner: Owner,
    disconnected: Option<watch::Receiver<bool>>,
) -> Result<Payload> {
    operation.check_protection(&shared.lock().await.settings)?;
    match &operation {
        Command::PacSetSource { source, expected } => {
            return json_payload(
                crate::engine::pac_subscription::set_pac_source_cancellable(
                    shared,
                    source.clone(),
                    *expected,
                    disconnected,
                )
                .await?,
            );
        }
        Command::PacRefresh => {
            return json_payload(
                crate::engine::pac_subscription::refresh_pac_cancellable(shared, disconnected)
                    .await?,
            );
        }
        _ => {}
    }
    if matches!(
        operation,
        Command::RuleSetImport { .. } | Command::RuleSetRefresh { .. }
    ) {
        return json_payload(Engine::acquire_rule_set(shared, operation, disconnected).await?);
    }
    match operation {
        Command::DoctorRun { .. } | Command::DoctorFix { .. } => {
            return dispatch_doctor(shared, operation).await;
        }
        Command::RuleSetImportPresets {
            keys,
            format,
            expected,
        } => {
            return json_payload(
                Engine::import_rule_set_presets(shared, keys, format, expected, disconnected)
                    .await?,
            );
        }
        Command::RuleSetApplyScheme {
            scheme_id,
            profile_id,
            proxy_target,
            direct_target,
            reject_target,
            format,
            expected,
        } => {
            return json_payload(
                Engine::apply_rule_set_scheme(
                    shared,
                    scheme_id,
                    profile_id,
                    proxy_target,
                    direct_target,
                    reject_target,
                    format,
                    expected,
                    disconnected,
                )
                .await?,
            );
        }
        Command::RuleSetRefreshAll => {
            return json_payload(Engine::refresh_all_rule_sets(shared, disconnected).await?);
        }
        operation => match operation {
            Command::SubscriptionSource { request } => {
                return json_payload(
                    Engine::subscription_source(shared, request, disconnected).await?,
                );
            }
            Command::RecoverUnreachable
            | Command::ConnectionHistory { .. }
            | Command::ConnectionDiagnostic { .. }
            | Command::DnsCache { .. }
            | Command::Delay { .. }
            | Command::GroupHealth { .. }
            | Command::GroupHealthRetest { .. }
            | Command::TrafficLedgerQuery { .. }
            | Command::TrafficLedgerClear
            | Command::GeoUpdate
            | Command::GeoUpdateSource { .. }
            | Command::FakeIpFilterPresetSet { .. }
            | Command::BrowserInspect { .. } => {
                return dispatch_unlocked_queries(shared, operation, owner, disconnected).await;
            }
            Command::UpdateInstall
            | Command::UpdatePrepareTerminal
            | Command::UpdateSelected { .. }
            | Command::Import { .. }
            | Command::ImportWithAge { .. }
            | Command::ImportWithPlugin { .. }
            | Command::EditProfilePlugin { .. }
            | Command::ProfileExtensionPreview { .. }
            | Command::ProfileScriptFetch { .. }
            | Command::BackupCreate { .. }
            | Command::BackupPreview { .. }
            | Command::BackupRemoteUpload { .. }
            | Command::BackupRemotePreview { .. } => {
                return dispatch_transfers_and_updates(shared, operation, disconnected).await;
            }
            other => {
                return dispatch_locked(shared, other, owner).await;
            }
        },
    }
}

#[inline(never)]
fn dispatch_unlocked_queries<'a>(
    shared: &'a Arc<Mutex<Engine>>,
    operation: Command,
    owner: Owner,
    disconnected: Option<watch::Receiver<bool>>,
) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<Payload>> + Send + 'a>> {
    Box::pin(async move {
        match operation {
            Command::RecoverUnreachable => {
                json_payload(Engine::recover_unreachable_cancellable(shared, disconnected).await?)
            }
            Command::ConnectionHistory { .. }
            | Command::ConnectionDiagnostic { .. }
            | Command::DnsCache { .. } => read_request_diagnostics(shared, operation).await,
            Command::Delay { name, group } => {
                let api = {
                    let mut engine = shared.lock().await;
                    start(&mut engine).await?;
                    engine.api.clone()
                };
                let measure =
                    peko_client_core::runtime::diagnostics::track("delay", false, async {
                        match name.as_deref() {
                            Some(name) if group => api.delay_group(name).await,
                            Some(name) => api.delay_node(name).await,
                            None => api.delay_all_nodes().await,
                        }
                    });
                let result = match disconnected.clone() {
                    Some(mut rx) => tokio::select! {
                        result = measure => result?,
                        _ = async move {
                            if *rx.borrow() {
                                return;
                            }
                            let _ = rx.wait_for(|closed| *closed).await;
                        } => anyhow::bail!("测速已取消"),
                    },
                    None => measure.await?,
                };
                if (name.is_none() || group)
                    && !result.is_empty()
                    && result.values().all(|delay| *delay == 0)
                    && let Err(error) =
                        Engine::recover_unreachable_cancellable(shared, disconnected).await
                {
                    shared
                        .lock()
                        .await
                        .record_failure(&format!("节点状态复测未完成，已保留网络设置：{error:#}"));
                }
                json_payload(result)
            }
            Command::GroupHealth { group } => {
                let api = {
                    let engine = shared.lock().await;
                    if !engine.running() {
                        return json_payload(
                            Option::<peko_client_core::api::GroupHealthSnapshot>::None,
                        );
                    }
                    engine.api.clone()
                };
                json_payload(api.group_health(&group).await?)
            }
            Command::GroupHealthRetest {
                group,
                source,
                member,
            } => {
                let api = {
                    let engine = shared.lock().await;
                    anyhow::ensure!(engine.running(), "请先启动内核后再复测负载均衡组健康状态");
                    engine.api.clone()
                };
                json_payload(
                    api.retest_group_health(&group, source.as_deref().zip(member.as_deref()))
                        .await?,
                )
            }
            Command::GeoUpdate => {
                Engine::update_geo_cancellable(shared, disconnected).await?;
                Ok(Value::Null.into())
            }
            Command::GeoUpdateSource { source } => {
                Engine::update_geo_source_cancellable(shared, source, disconnected).await?;
                Ok(Value::Null.into())
            }
            Command::FakeIpFilterPresetSet { preset } => {
                Engine::set_fake_ip_filter_preset(shared, preset, disconnected).await?;
                Ok(Value::Null.into())
            }
            Command::TrafficLedgerQuery { query } => {
                let (
                    api,
                    running,
                    enabled,
                    record_hosts,
                    record_apps,
                    db_size_bytes,
                    profile_labels,
                ) = {
                    let engine = shared.lock().await;
                    (
                        engine.api.clone(),
                        engine.running(),
                        engine.settings.traffic_stats_enabled,
                        engine.settings.traffic_stats_record_hosts,
                        engine.settings.traffic_stats_record_apps,
                        engine.traffic_db_size_bytes(),
                        engine.sync_traffic_profile_labels(),
                    )
                };
                let (core_v2, report, db_size_bytes) = if running && enabled {
                    let core_v2 = match api.version_capabilities().await {
                        Ok(caps) => caps.capabilities.iter().any(|cap| {
                            cap == peko_client_core::api::REQUIRED_TRAFFIC_LEDGER_V2_CAPABILITY
                        }),
                        Err(_) => false,
                    };
                    let report = api.traffic_ledger(&query).await?;
                    let size = if report.db_size_bytes > 0 {
                        report.db_size_bytes
                    } else {
                        db_size_bytes
                    };
                    (core_v2, Some(report), size)
                } else {
                    (true, None, db_size_bytes)
                };
                json_payload(crate::control::TrafficLedgerEnvelope {
                    enabled,
                    record_hosts,
                    record_apps,
                    running,
                    core_v2,
                    db_size_bytes,
                    profile_labels,
                    report,
                })
            }
            Command::TrafficLedgerClear => {
                let api = {
                    let engine = shared.lock().await;
                    engine.settings.require_mutable()?;
                    if !engine.running() {
                        engine.clear_traffic_ledger_offline()?;
                        return json_payload(json!({
                            "cleared": true,
                            "db_size_bytes": engine.traffic_db_size_bytes(),
                        }));
                    }
                    engine.api.clone()
                };
                api.clear_traffic_ledger().await?;
                let db_size_bytes = {
                    let engine = shared.lock().await;
                    engine.traffic_db_size_bytes()
                };
                json_payload(json!({
                    "cleared": true,
                    "db_size_bytes": db_size_bytes,
                }))
            }
            Command::BrowserInspect {
                host,
                url,
                sub_hosts,
                caller_app,
            } => json_payload(
                Box::pin(super::browser::inspect(
                    shared, owner, host, url, sub_hosts, caller_app,
                ))
                .await?,
            ),
            _ => unreachable!("unexpected command in dispatch_unlocked_queries"),
        }
    })
}

#[inline(never)]
fn dispatch_transfers_and_updates<'a>(
    shared: &'a Arc<Mutex<Engine>>,
    operation: Command,
    disconnected: Option<watch::Receiver<bool>>,
) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<Payload>> + Send + 'a>> {
    Box::pin(async move {
        match operation {
            Command::UpdateInstall => install_update(shared, disconnected, false, false, None)
                .await
                .map(Payload::from),
            Command::UpdatePrepareTerminal => {
                install_update(shared, disconnected, true, false, None)
                    .await
                    .map(Payload::from)
            }
            Command::UpdateSelected {
                version,
                preview,
                terminal,
                start_after_install,
            } => install_update(
                shared,
                disconnected,
                terminal,
                start_after_install,
                Some((version, preview)),
            )
            .await
            .map(Payload::from),
            Command::Import {
                name,
                source,
                id,
                expect_current,
            } => {
                let imported = Engine::import_cancellable(
                    shared,
                    SubscriptionImport {
                        name,
                        source,
                        existing: id,
                        expect_current,
                        age_key: None,
                    },
                    disconnected,
                )
                .await?;
                Ok(json!(imported).into())
            }
            Command::ImportWithAge { name, source, key } => {
                let imported = Engine::import_cancellable(
                    shared,
                    SubscriptionImport {
                        name,
                        source,
                        existing: None,
                        expect_current: false,
                        age_key: Some(key),
                    },
                    disconnected,
                )
                .await?;
                Ok(json!(imported).into())
            }
            Command::ImportWithPlugin {
                plugin_id,
                name,
                raw_input,
                fields,
            } => json_payload(
                Engine::import_with_plugin_shared(
                    shared,
                    plugin_id,
                    name,
                    raw_input,
                    fields,
                    disconnected,
                )
                .await?,
            ),
            Command::EditProfilePlugin {
                id,
                name,
                raw_input,
                fields,
                cleared_secrets,
                clear_session,
                refresh,
                reauth,
            } => json_payload(
                Engine::edit_profile_plugin_shared(
                    shared,
                    crate::engine::EditProfilePluginRequest {
                        id,
                        name,
                        raw_input,
                        fields,
                        cleared_secrets,
                        clear_session,
                        refresh,
                        reauth,
                    },
                    disconnected,
                )
                .await?,
            ),
            Command::ProfileExtensionPreview {
                profile_id,
                draft,
                expected,
            } => json_payload(
                Engine::preview_profile_extension(
                    shared,
                    profile_id,
                    draft,
                    expected,
                    disconnected,
                )
                .await?,
            ),
            Command::ProfileScriptFetch { url, script_id } => {
                let url =
                    reqwest::Url::parse(&url).map_err(|_| anyhow::anyhow!("订阅脚本 URL 无效"))?;
                json_payload(
                    Engine::fetch_profile_script(shared, url, script_id, disconnected).await?,
                )
            }
            Command::BackupCreate { path } => {
                Engine::create_backup_file(shared, path).await?;
                Ok(Value::Null.into())
            }
            Command::BackupPreview { path, scope } => {
                json_payload(Engine::preview_backup_file(shared, path, scope, disconnected).await?)
            }
            Command::BackupRemoteUpload { destination, auth } => json_payload(
                Engine::upload_remote_backup(shared, destination, auth, disconnected).await?,
            ),
            Command::BackupRemotePreview {
                receipt,
                scope,
                auth,
            } => json_payload(
                Engine::preview_remote_backup(shared, receipt, scope, auth, disconnected).await?,
            ),
            _ => unreachable!("unexpected command in dispatch_transfers_and_updates"),
        }
    })
}

#[inline(never)]
fn dispatch_locked<'a>(
    shared: &'a Arc<Mutex<Engine>>,
    operation: Command,
    owner: Owner,
) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<Payload>> + Send + 'a>> {
    Box::pin(dispatch_locked_inner(shared, operation, owner))
}

async fn dispatch_locked_inner(
    shared: &Arc<Mutex<Engine>>,
    operation: Command,
    owner: Owner,
) -> Result<Payload> {
    // GUI actions already return their fresh models. Console mutations also
    // invalidate attached views, without copying full lists on every tick.
    let changes_view = matches!(
        operation,
        Command::Start
            | Command::Stop
            | Command::Restart
            | Command::RecoverNetwork
            | Command::Shutdown
            | Command::Quit
            | Command::Settings { .. }
            | Command::ConfigSet { .. }
            | Command::Ports { .. }
            | Command::RuleOverrides { .. }
            | Command::RuleChange { .. }
            | Command::ActiveShortcut { .. }
            | Command::SaveRules { .. }
            | Command::Activate { .. }
            | Command::DeleteProfile { .. }
            | Command::Select { .. }
            | Command::Mode { .. }
            | Command::Proxy { .. }
            | Command::ProxySelection { .. }
            | Command::SetRoutingPipelineOrder { .. }
            | Command::ApplicationCapture { .. }
            | Command::Protect { .. }
            | Command::Delay { .. }
            | Command::BrowserSiteRuleSet { .. }
            | Command::BrowserSiteRuleRemove { .. }
            | Command::BrowserSiteRuleToggle { .. }
    );
    let mut engine = shared.lock().await;
    engine.reap_application_capture();
    operation.check_protection(&engine.settings)?;
    if changes_view {
        engine.invalidate_views();
    }
    match operation {
        Command::ProfilePluginBindingShow { profile_id } => {
            return json_payload(engine.profile_plugin_binding_view(&profile_id).await?);
        }
        Command::ProfileExtensionShow { profile_id } => {
            return json_payload(engine.profile_extension_document(&profile_id)?);
        }
        Command::ProfileExtensionCancel { preview_sha256 } => {
            engine.cancel_profile_extension(&preview_sha256);
        }
        Command::ProfileExtensionApply {
            profile_id,
            draft,
            expected,
            preview_sha256,
        } => {
            engine
                .apply_profile_extension(&profile_id, draft, expected, &preview_sha256)
                .await?;
        }
        Command::ProfileScriptSave { draft } => engine.save_script_draft(draft)?,
        Command::ProfileScriptRead { approval } => {
            return json_payload(engine.read_approved_script(&approval)?);
        }
        Command::ProfileExtensionPreview { .. } | Command::ProfileScriptFetch { .. } => {
            unreachable!()
        }
        Command::PacStatus => return json_payload(engine.pac_status()),
        Command::PacPreview { input } => return json_payload(engine.preview_pac(&input)?),
        Command::PacSetSource { .. } | Command::PacRefresh => unreachable!(),
        Command::Meta => return json_payload(meta(&engine, owner)?),
        Command::RequestDiagnosticsSet { enabled } => {
            engine.set_request_diagnostics(enabled).await?
        }
        Command::RequestDiagnosticsSetForView { enabled, revision } => {
            engine
                .set_request_diagnostics_for_view(enabled, revision)
                .await?
        }
        Command::ConnectionHistory { .. }
        | Command::ConnectionDiagnostic { .. }
        | Command::DnsCache { .. } => {
            unreachable!("diagnostics reads release the owner before querying the core")
        }

        Command::Snapshot { scope, header } => {
            if scope == Scope::Logs {
                engine.retain_external_logs();
            }
            let snapshot = engine.poll_with_header(scope, header).await?;
            return Ok(Payload::Snapshot(Box::new(Poll {
                meta: meta(&engine, owner)?,
                snapshot,
            })));
        }
        Command::Start => {
            if !engine.running() {
                engine.start_with_proxy_mode().await?;
            }
        }
        Command::Stop => engine.stop().await?,
        Command::Restart => {
            engine.stop().await?;
            start(&mut engine).await?;
        }
        Command::RecoverNetwork => engine.recover_network().await?,
        Command::RecoverUnreachable => unreachable!("handled before locking the owner"),
        Command::Shutdown => {
            engine.stop().await?;
            let shutdown = owner == Owner::Daemon && super::gui_pid(&engine.store)?.is_none();
            if shutdown {
                engine.stop_windows_service_if_idle().await?;
            }
            return Ok(json!({"shutdown": shutdown}).into());
        }
        Command::Quit => {
            engine.stop().await?;
            let shutdown = owner == Owner::Daemon;
            if shutdown {
                engine.stop_windows_service_if_idle().await?;
            }
            return Ok(json!({"shutdown": shutdown}).into());
        }
        Command::Settings { settings, expected } => {
            if let Some(mut expected) = expected {
                let mut current = serde_json::to_value(&engine.settings)?;
                if expected.get("profile_extensions").is_none()
                    && let Some(current) = current.as_object_mut()
                {
                    current.remove("profile_extensions");
                }
                // Dedicated edits do not invalidate an older window's general settings.
                for snapshot in [&mut current, &mut expected] {
                    if let Some(fields) = snapshot.as_object_mut() {
                        fields.remove("desktop_application_rules");
                        fields.remove("desktop_application_default_outbound");
                    }
                }
                anyhow::ensure!(current == expected, "设置已被另一客户端修改，请刷新后重试");
            }
            engine.save_settings(*settings).await?;
        }
        Command::DesktopApplicationRulesDocument { profile } => {
            return json_payload(engine.desktop_application_rules_document(&profile).await?);
        }
        Command::DesktopApplicationRules { change } => {
            return json_payload(engine.save_desktop_application_rules(change).await?);
        }
        Command::SetRoutingPipelineOrder { order } => {
            engine.set_routing_pipeline_order(order).await?;
        }
        Command::ListRunningProcesses => {
            return json_payload(engine.list_running_processes().await?);
        }
        Command::ApplicationCapture { change } => {
            return json_payload(engine.apply_application_capture(change).await?);
        }
        Command::RuleOverrides { overrides } => engine.save_rule_overrides(overrides).await?,
        Command::ConfigSet { key, value } => {
            if key == "mixed_port" {
                let port: u16 = serde_json::from_value(value)?;
                anyhow::ensure!(port != 0, "代理端口必须非零");
                engine.save_ports(port).await?;
            } else {
                let settings = super::mutations::setting(&engine.settings, &key, value)?;
                engine.save_settings(settings).await?;
            }
        }
        Command::RuleChange { id, change } => {
            let document = engine.rule_document(&id)?;
            change_rule(&mut engine, &id, document, change).await?;
        }
        Command::ActiveShortcut { id, index, enabled } => {
            anyhow::ensure!(
                engine.settings.active_profile.as_deref() == Some(id.as_str()),
                "当前订阅已变化，请返回快捷规则页重新选择"
            );
            let document = engine.rule_document(&id)?;
            anyhow::ensure!(
                !document
                    .included
                    .get(index)
                    .copied()
                    .ok_or_else(|| anyhow::anyhow!("未知快捷规则"))?,
                "订阅已包含此规则，无需重复添加；请返回刷新"
            );
            change_rule(
                &mut engine,
                &id,
                document,
                RuleChange::Shortcut { index, enabled },
            )
            .await?;
        }
        Command::Ports { mixed } => engine.save_ports(mixed).await?,
        Command::Import { .. }
        | Command::ImportWithAge { .. }
        | Command::ImportWithPlugin { .. }
        | Command::EditProfilePlugin { .. } => {
            unreachable!("handled before locking the owner")
        }
        Command::EditProfile { id, name, source } => engine.edit_profile(&id, &name, &source)?,
        Command::EditProfileAge {
            id,
            name,
            source,
            key,
        } => engine.edit_profile_with_age(
            &id,
            &name,
            &source,
            key.map_or(AgeKeyUpdate::Clear, AgeKeyUpdate::Set),
        )?,
        Command::Activate { id } => engine.activate(id).await?,
        Command::DeleteProfile { id } => engine.delete_profile(&id).await?,
        Command::BackupApply { ticket, expected } => engine.apply_restore(ticket, expected).await?,
        Command::BackupCreate { .. }
        | Command::BackupPreview { .. }
        | Command::BackupRemoteUpload { .. }
        | Command::BackupRemotePreview { .. } => unreachable!(),
        Command::RuleSetList => {
            return json_payload(engine.rule_set_list().await?);
        }
        Command::RuleSetPreview {
            id,
            include_revision,
        } => {
            return json_payload(engine.rule_set_preview(id, include_revision).await?);
        }
        Command::RuleSetBindings {
            profile_id,
            bindings,
            expected,
        } => {
            engine
                .bind_rule_sets(&profile_id, bindings, expected)
                .await?;
            return json_payload(
                json!({"pending_activation":engine.rule_sets_pending(&profile_id)}),
            );
        }
        Command::RuleSetRemove { id, expected } => engine.remove_rule_set(id, expected).await?,
        Command::LoadBalancePreview { profile_id, group } => {
            return json_payload(engine.preview_load_balance_group(&profile_id, &group)?);
        }
        Command::LoadBalanceSave { profile_id, groups } => {
            engine
                .save_profile_load_balance_groups(&profile_id, groups)
                .await?;
            return json_payload(json!({ "saved": true }));
        }
        Command::GroupHealth { .. } | Command::GroupHealthRetest { .. } => {
            unreachable!("handled before locking")
        }
        Command::RuleSetImport { .. }
        | Command::RuleSetRefresh { .. }
        | Command::RuleSetImportPresets { .. }
        | Command::RuleSetApplyScheme { .. }
        | Command::RuleSetRefreshAll => {
            unreachable!("handled before locking")
        }
        Command::RuleDocument { id, summary_only } => {
            if summary_only {
                let (status, source_bytes) = engine.rule_shortcuts(&id)?;
                return Ok(Payload::RuleShortcutStatus {
                    status,
                    source_bytes,
                });
            }
            return Ok(Payload::RuleDocument(Box::new(engine.rule_document(&id)?)));
        }
        Command::SaveRules {
            id,
            rules,
            expected,
        } => {
            engine
                .save_profile_rules_checked(&id, rules, expected)
                .await?
        }
        Command::Select { group, node } => {
            start(&mut engine).await?;
            engine.select_node(&group, &node).await?;
        }
        Command::Mode { mode } => {
            if engine.running() {
                engine.select_mode(&mode).await?;
            } else {
                let settings = Settings {
                    run_mode: mode,
                    ..engine.settings.clone()
                };
                engine.save_settings(settings).await?;
            }
        }
        Command::Proxy { mode } => {
            if mode == crate::engine::ProxyMode::Off && !engine.running() {
                anyhow::ensure!(
                    engine.settings.claude_protection.is_none(),
                    "请先关闭 Claude 保护"
                );
                engine.proxy_mode(mode).await?;
                let mut settings = engine.settings.clone();
                settings.set_proxy_selection(crate::engine::ProxySelection::from_legacy(mode));
                engine.save_settings(settings).await?;
            } else {
                if !engine.running()
                    && engine
                        .application_capture_state()
                        .is_some_and(|state| state.selected)
                {
                    engine.start().await?;
                } else {
                    start(&mut engine).await?;
                }
                engine.select_proxy_mode(mode).await?;
            }
        }
        Command::ProxySelection { selection } => {
            let selection = selection.normalized();
            if selection.is_off() && !engine.running() {
                anyhow::ensure!(
                    engine.settings.claude_protection.is_none(),
                    "请先关闭 Claude 保护"
                );
                engine.proxy_selection(selection).await?;
                let mut settings = engine.settings.clone();
                settings.set_proxy_selection(selection);
                engine.save_settings(settings).await?;
            } else {
                if !engine.running()
                    && engine
                        .application_capture_state()
                        .is_some_and(|state| state.selected)
                {
                    engine.start().await?;
                } else {
                    start(&mut engine).await?;
                }
                engine.select_proxy_selection(selection).await?;
            }
        }
        Command::Protect { enabled } => {
            if enabled {
                start(&mut engine).await?;
            }
            engine.claude_protection(enabled).await?;
        }
        Command::TrayNodes => return json_payload(engine.tray_nodes().await?),
        Command::Delay { .. } => unreachable!("handled before locking the owner"),
        Command::Close { id } => {
            if let Some(id) = id {
                engine.api.close_connection(&id).await?;
            } else {
                engine.api.close_connections().await?;
            }
        }
        Command::RuntimeDiagnostics => {
            return json_payload(peko_client_core::runtime::diagnostics::snapshot());
        }
        Command::Logs { clear } => {
            if clear {
                engine.clear_logs()?;
            }
            engine.retain_external_logs();
            engine.set_logs(true);
            return json_payload(engine.log_snapshot()?);
        }
        Command::ExportLogs => return json_payload(engine.export_logs()?),
        Command::RecordFailure { message } => engine.record_failure(&message),
        Command::GeoUpdate
        | Command::GeoUpdateSource { .. }
        | Command::FakeIpFilterPresetSet { .. } => {
            unreachable!("handled before locking the owner")
        }
        Command::GeoInstall { path } => engine.install_geo(&path).await?,
        Command::GlobalOverrideDocument => {
            return json_payload(engine.global_override_document().await?);
        }
        Command::SubscriptionSource { .. }
        | Command::DoctorRun { .. }
        | Command::DoctorFix { .. } => unreachable!("handled before locking the owner"),
        Command::SaveGlobalOverride { change } => engine.save_global_override(change).await?,
        Command::CheckGlobalOverride { change } => engine.check_global_override(change).await?,
        Command::CheckConfig => {
            engine.check_effective_config().await?;
            return Ok(json!({"valid":true}).into());
        }
        Command::EffectiveConfig => return Ok(json!({"yaml":engine.effective_config()?}).into()),
        Command::Notify { title, message } => {
            crate::platform::notification::show(&title, &message).await?
        }
        Command::Autostart { enabled } => {
            if let Some(enabled) = enabled {
                crate::platform::set_autostart(enabled)?;
            }
            return Ok(json!({"enabled":crate::platform::autostart_enabled()?}).into());
        }
        Command::UpdateInstall => unreachable!("handled before locking the owner"),
        Command::UpdatePrepareTerminal => unreachable!("handled before locking the owner"),
        Command::UpdateSelected { .. } => unreachable!("handled before locking the owner"),
        Command::TrafficLedgerQuery { .. }
        | Command::TrafficLedgerClear
        | Command::BrowserInspect { .. } => {
            unreachable!("handled before locking the owner")
        }
        Command::BrowserSiteRuleSet {
            match_type,
            payload,
            policy,
            target,
            close_connections,
            scope,
            caller_app,
        } => {
            drop(engine);
            return json_payload(
                Box::pin(super::browser::set_site_rule(
                    shared,
                    match_type,
                    payload,
                    policy,
                    target,
                    close_connections,
                    scope,
                    caller_app,
                ))
                .await?,
            );
        }
        Command::BrowserSiteRuleRemove {
            rule_id,
            close_connections,
        } => {
            drop(engine);
            return json_payload(
                Box::pin(super::browser::remove_site_rule(
                    shared,
                    rule_id,
                    close_connections,
                ))
                .await?,
            );
        }
        Command::BrowserSiteRuleToggle {
            rule_id,
            enabled,
            close_connections,
        } => {
            drop(engine);
            return json_payload(
                Box::pin(super::browser::toggle_site_rule(
                    shared,
                    rule_id,
                    enabled,
                    close_connections,
                ))
                .await?,
            );
        }
        Command::UpdateCommitTerminal { directory } => {
            #[cfg(target_os = "linux")]
            {
                crate::update::commit_terminal_install(&directory, &mut engine).await?;
                return Ok(json!({"shutdown":true}).into());
            }
            #[cfg(not(target_os = "linux"))]
            {
                let _ = directory;
                anyhow::bail!("当前平台不支持 Linux 终端安装交接");
            }
        }
    }
    Ok(Value::Null.into())
}

async fn read_request_diagnostics(
    shared: &Arc<Mutex<Engine>>,
    operation: Command,
) -> Result<Payload> {
    let require_confirmed_recording = !matches!(operation, Command::DnsCache { .. });
    let (api, generation, enabled) = {
        let mut engine = shared.lock().await;
        operation.check_protection(&engine.settings)?;
        let enabled = engine.request_diagnostics_enabled();
        if !enabled && matches!(operation, Command::ConnectionDiagnostic { .. }) {
            return Ok(Value::Null.into());
        }
        let generation = engine.request_diagnostics_generation(require_confirmed_recording)?;
        (engine.api.clone(), generation, enabled)
    };
    let result = async {
        match operation {
            Command::ConnectionHistory { query, epoch } => {
                if !enabled {
                    // Probe support without returning any history while recording is off.
                    let probe = HistoryQuery {
                        before: None,
                        limit: 1,
                    };
                    anyhow::ensure!(
                        api.connection_history(probe).await?.is_none(),
                        "请先开启本次运行的请求诊断"
                    );
                    return Ok(Value::Null.into());
                }
                let prefix = format!("{}:{}/", generation.0, generation.1);
                if query.before.is_some() {
                    anyhow::ensure!(
                        epoch
                            .as_deref()
                            .is_some_and(|epoch| epoch.starts_with(&prefix)),
                        "连接历史已变更，请从第一页重新查询"
                    );
                }
                let mut page = api.connection_history(query).await?;
                if let Some(page) = &mut page {
                    // Bind the core's epoch to this owner and view, including mode changes
                    // that leave the core's recording generation intact.
                    page.epoch.insert_str(0, &prefix);
                    anyhow::ensure!(
                        epoch.is_none_or(|epoch| epoch == page.epoch),
                        "连接历史已变更，请从第一页重新查询"
                    );
                }
                json_payload(page)
            }
            Command::ConnectionDiagnostic { id } => {
                json_payload(api.connection_diagnostic(&id).await?)
            }
            Command::DnsCache { search, limit } => {
                json_payload(api.dns_cache(search.as_deref(), limit).await?)
            }
            _ => unreachable!(),
        }
    }
    .await;
    let mut engine = shared.lock().await;
    anyhow::ensure!(
        engine
            .request_diagnostics_generation(require_confirmed_recording)
            .is_ok_and(|current| current == generation),
        "请求诊断状态已变更，请重新查询"
    );
    result
}

fn json_payload(value: impl Serialize) -> Result<Payload> {
    Ok(serde_json::to_value(value)?.into())
}

async fn install_update(
    shared: &Arc<Mutex<Engine>>,
    mut disconnected: Option<watch::Receiver<bool>>,
    terminal: bool,
    start_after_install: bool,
    expected: Option<(String, bool)>,
) -> Result<Value> {
    anyhow::ensure!(!start_after_install || terminal, "自动启动仅支持终端安装");
    #[cfg(not(target_os = "linux"))]
    anyhow::ensure!(!terminal, "当前平台不支持 Linux 终端安装交接");
    crate::update::ensure_installable()?;
    let (job, download, prereleases) = Engine::download_app_update_with(
        shared,
        &mut disconnected,
        |port, prereleases, api| async move {
            let available = crate::update::check_with_prereleases(port, prereleases)
                .await?
                .require_available(peko_client_core::config::Language::SimplifiedChinese)?;
            available.require_selected(expected.as_ref())?;
            crate::update::download(available, port, Some(api), |_| {}).await
        },
    )
    .await?;
    #[cfg(target_os = "linux")]
    if terminal {
        let engine = shared.lock().await;
        job.ensure_current(&disconnected)?;
        engine.settings.require_mutable()?;
        anyhow::ensure!(
            engine.settings.update_prereleases == prereleases,
            "更新通道已改变，请重新检查更新"
        );
        let directory = crate::update::prepare_terminal_install(
            Arc::new(download),
            &engine,
            start_after_install,
        )?;
        return Ok(json!({"installer":directory,"shutdown":false}));
    }
    #[cfg(any(windows, target_os = "macos"))]
    let deferred =
        cfg!(target_os = "macos") || crate::update::supports_deferred_install(download.version());
    #[cfg(any(windows, target_os = "macos"))]
    let (mut engine, session) = if deferred {
        prepare_update_handoff(
            shared,
            &job,
            &disconnected,
            prereleases,
            |parent, gui, data_dir| async move {
                tokio::task::spawn_blocking(move || {
                    crate::update::handoff_owner_deferred_at(
                        Arc::new(download),
                        parent,
                        gui,
                        Some(data_dir),
                    )
                })
                .await?
            },
            |session| session.cancel(),
        )
        .await?
    } else {
        let engine = shared.lock().await;
        job.ensure_current(&disconnected)?;
        engine.settings.require_mutable()?;
        anyhow::ensure!(
            engine.settings.update_prereleases == prereleases,
            "更新通道已改变，请重新检查更新"
        );
        let gui = super::gui_pid(&engine.store)?;
        let parent = gui.unwrap_or_else(std::process::id);
        let data_dir = engine.store.root.clone();
        let session = tokio::task::spawn_blocking(move || {
            crate::update::handoff_owner_at(
                Arc::new(download),
                parent,
                gui.is_some(),
                Some(data_dir),
            )
        })
        .await??;
        (engine, session)
    };
    #[cfg(not(any(windows, target_os = "macos")))]
    let (mut engine, session) = {
        let engine = shared.lock().await;
        job.ensure_current(&disconnected)?;
        engine.settings.require_mutable()?;
        anyhow::ensure!(
            engine.settings.update_prereleases == prereleases,
            "更新通道已改变，请重新检查更新"
        );
        let gui = super::gui_pid(&engine.store)?;
        let parent = gui.unwrap_or_else(std::process::id);
        let data_dir = engine.store.root.clone();
        let session = tokio::task::spawn_blocking(move || {
            crate::update::handoff_owner_at(
                Arc::new(download),
                parent,
                gui.is_some(),
                Some(data_dir),
            )
        })
        .await??;
        (engine, session)
    };
    #[cfg(any(windows, target_os = "macos"))]
    let was_running = engine.running();
    if let Err(error) = engine.stop().await {
        if let Err(cancel_error) = session.cancel() {
            return Err(error.context(format!("取消更新交接失败（{cancel_error:#}）")));
        }
        return Err(error);
    }
    #[cfg(not(any(windows, target_os = "macos")))]
    if let Err(error) = super::request_gui_exit(&engine.store) {
        if let Err(cancel_error) = session.cancel() {
            return Err(error.context(format!("取消更新交接失败（{cancel_error:#}）")));
        }
        return Err(error);
    }
    #[cfg(any(windows, target_os = "macos"))]
    if let Err(error) = (if deferred { session.commit() } else { Ok(()) })
        .and_then(|()| super::request_gui_exit(&engine.store))
    {
        let cancel_error = session.cancel().err();
        if was_running {
            return match (engine.start_with_proxy_mode().await, cancel_error) {
                (Ok(()), None) => Err(error.context("更新交接失败，已重新启动内核")),
                (Ok(()), Some(cancel_error)) => Err(error.context(format!(
                    "更新交接失败，已重新启动内核；取消更新交接失败（{cancel_error:#}）"
                ))),
                (Err(restart), None) => {
                    Err(error.context(format!("更新交接失败，重新启动内核也失败：{restart:#}")))
                }
                (Err(restart), Some(cancel_error)) => Err(error.context(format!(
                    "更新交接失败，重新启动内核也失败：{restart:#}；取消更新交接失败（{cancel_error:#}）"
                ))),
            };
        }
        if let Some(cancel_error) = cancel_error {
            return Err(error.context(format!(
                "更新交接失败，取消更新交接也失败（{cancel_error:#}）"
            )));
        }
        return Err(error.context("更新交接失败，已保留旧版本"));
    }
    Ok(json!({"shutdown":true,"installer":session.directory}))
}

impl Engine {
    pub fn effective_config(&self) -> Result<String> {
        let id = self
            .settings
            .active_profile
            .as_deref()
            .ok_or_else(|| anyhow::anyhow!("尚未选择订阅"))?;
        let raw = read_profile(&self.store.profile_path(id)?)?;
        self.effective_profile(&raw, id)
    }
    pub async fn check_effective_config(&self) -> Result<()> {
        self.check_payload(&self.effective_config()?).await
    }
}

#[cfg(test)]
mod tests;
