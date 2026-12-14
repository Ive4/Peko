use super::{DoctorContext, network, runtime};
use crate::{
    assets,
    control::{self, Command, Meta},
    engine::{ProxyMode, ProxySelection},
    platform,
};
use anyhow::{Context, Result, anyhow, bail, ensure};
use peko_client_core::config::{Language, Settings, Store};
use peko_client_core::doctor::{
    FixItemResult, FixItemStatus, FixReport, FixRequest, PlannedFix, plan_fixes,
};
use serde_json::Value;
use std::{net::TcpListener, path::Path, time::Instant};

pub async fn fix(ctx: DoctorContext, request: FixRequest) -> FixReport {
    fix_with_callback(ctx, request, |_| {}).await
}

pub async fn fix_with_callback(
    ctx: DoctorContext,
    request: FixRequest,
    mut on_item: impl FnMut(&FixItemResult),
) -> FixReport {
    let started = Instant::now();
    let lang = ctx.options.language;
    let initial_report = Box::pin(super::run(ctx.clone())).await;
    let plan = plan_fixes(&initial_report, &request, lang);

    if request.dry_run {
        let mut items = Vec::with_capacity(plan.len());
        for planned in plan {
            let item = FixItemResult {
                check_id: planned.check_id,
                fix_id: planned.fix_id,
                tier: planned.tier,
                status: planned.pre_status,
                summary: planned.summary,
                detail: planned.detail,
                command: planned.command,
                elapsed_ms: 0,
            };
            on_item(&item);
            items.push(item);
        }
        return FixReport::new(
            true,
            request.allow_privileged,
            started.elapsed().as_millis() as u64,
            items,
            initial_report,
        );
    }

    let probe = runtime::probe_backend(&ctx.data_root).await;
    let mut items = Vec::with_capacity(plan.len());
    let mut any_applied = false;
    for planned in plan {
        let item = Box::pin(execute_planned(&ctx, &request, &probe, planned)).await;
        if item.status == FixItemStatus::Applied {
            any_applied = true;
        }
        on_item(&item);
        items.push(item);
    }

    let final_report = if any_applied {
        Box::pin(super::run(ctx)).await
    } else {
        initial_report
    };

    FixReport::new(
        false,
        request.allow_privileged,
        started.elapsed().as_millis() as u64,
        items,
        final_report,
    )
}

fn finish_item(
    planned: &PlannedFix,
    status: FixItemStatus,
    summary: impl Into<String>,
    detail: Option<String>,
    started: Instant,
) -> FixItemResult {
    FixItemResult {
        check_id: planned.check_id.clone(),
        fix_id: planned.fix_id.clone(),
        tier: planned.tier,
        status,
        summary: summary.into(),
        detail,
        command: planned.command.clone(),
        elapsed_ms: started.elapsed().as_millis() as u64,
    }
}

fn read_settings_if_present(data_root: &Path) -> Result<Option<Settings>> {
    let path = data_root.join("settings.json");
    if !path.is_file() {
        return Ok(None);
    }
    Ok(Some(
        Store {
            root: data_root.to_path_buf(),
        }
        .read_settings()?,
    ))
}

fn protection_lock_reason(language: Language) -> String {
    language
        .text(
            "Claude 保护启用中，禁止自动修改运行配置、代理或服务状态。",
            "Claude protection is active; automated configuration, proxy, and service mutations are blocked.",
        )
        .to_owned()
}

async fn refresh_live_meta(
    probe: &runtime::BackendProbe,
) -> Result<Option<(control::Remote, Meta)>> {
    let Some(remote) = probe.remote.as_ref() else {
        return Ok(None);
    };
    let meta: Meta = remote.request(Command::Meta).await?;
    Ok(Some((remote.clone(), meta)))
}

async fn execute_planned(
    ctx: &DoctorContext,
    request: &FixRequest,
    probe: &runtime::BackendProbe,
    planned: PlannedFix,
) -> FixItemResult {
    let lang = ctx.options.language;
    if planned.pre_status != FixItemStatus::Planned {
        return finish_item(
            &planned,
            planned.pre_status,
            planned.summary.clone(),
            planned.detail.clone(),
            Instant::now(),
        );
    }

    let started = Instant::now();
    match planned.fix_id.as_str() {
        "runtime.clean_stale_endpoint" => {
            fix_clean_stale_endpoint(ctx, &planned, lang, started).await
        }
        "network.switch_mixed_port" => {
            fix_switch_mixed_port(ctx, probe, &planned, lang, started).await
        }
        "network.repair_system_proxy" => {
            fix_repair_system_proxy(ctx, probe, &planned, lang, started).await
        }
        "install.refresh_geo" => fix_refresh_geo(ctx, probe, &planned, lang, started).await,
        "runtime.restart_core" => fix_restart_core(probe, &planned, lang, started).await,
        "integration.resolve_autostart" => {
            fix_resolve_autostart(ctx, &planned, lang, started).await
        }
        "integration.sync_service" => fix_sync_service(ctx, probe, &planned, lang, started).await,
        "privilege.tun_env" => {
            fix_privilege_tun_env(ctx, request, probe, &planned, lang, started).await
        }
        other => finish_item(
            &planned,
            FixItemStatus::Failed,
            lang.text("未注册的修复项。", "Unregistered remediation handler."),
            Some(format!("unknown fix_id: {other}")),
            started,
        ),
    }
}

async fn fix_clean_stale_endpoint(
    ctx: &DoctorContext,
    planned: &PlannedFix,
    lang: Language,
    started: Instant,
) -> FixItemResult {
    let root = ctx.data_root.clone();
    let result = tokio::task::spawn_blocking(move || -> Result<FixItemStatus> {
        let store = Store { root: root.clone() };
        if control::owner_locked(&store)? {
            return Ok(FixItemStatus::Skipped);
        }
        let path = root.join("control.json");
        let meta = match std::fs::symlink_metadata(&path) {
            Ok(meta) => meta,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return Ok(FixItemStatus::Skipped);
            }
            Err(error) => return Err(error.into()),
        };
        ensure!(meta.is_file(), "control.json 不是常规文件，拒绝清理");
        std::fs::remove_file(&path).context("清理残留 control.json 失败")?;
        Ok(FixItemStatus::Applied)
    })
    .await;

    match result {
        Ok(Ok(FixItemStatus::Applied)) => finish_item(
            planned,
            FixItemStatus::Applied,
            lang.text(
                "已清理未被引用的残留 control.json 控制端点文件。",
                "Removed the stale unowned control.json endpoint file.",
            ),
            None,
            started,
        ),
        Ok(Ok(FixItemStatus::Skipped)) => finish_item(
            planned,
            FixItemStatus::Skipped,
            lang.text(
                "控制端点已恢复占用或不存在，跳过清理。",
                "Control endpoint is absent or held by an active backend; skipped.",
            ),
            None,
            started,
        ),
        Ok(Ok(_)) => unreachable!(),
        Ok(Err(error)) => finish_item(
            planned,
            FixItemStatus::Failed,
            lang.text(
                "清理残留 control.json 失败。",
                "Failed to remove stale control.json.",
            ),
            Some(format!("{error:#}")),
            started,
        ),
        Err(error) => finish_item(
            planned,
            FixItemStatus::Failed,
            lang.text("清理任务异常中止。", "Cleanup task aborted."),
            Some(error.to_string()),
            started,
        ),
    }
}

async fn fix_switch_mixed_port(
    ctx: &DoctorContext,
    probe: &runtime::BackendProbe,
    planned: &PlannedFix,
    lang: Language,
    started: Instant,
) -> FixItemResult {
    let target_port = planned
        .action_target
        .as_deref()
        .and_then(|raw| raw.parse::<u16>().ok())
        .filter(|port| *port >= 1024 && TcpListener::bind(("127.0.0.1", *port)).is_ok());

    match refresh_live_meta(probe).await {
        Ok(Some((remote, meta))) => {
            if meta.settings.claude_protection.is_some() {
                return finish_item(
                    planned,
                    FixItemStatus::Blocked,
                    lang.text(
                        "Claude 保护启用中，未更改混合端口。",
                        "Claude protection is active; mixed_port left unchanged.",
                    ),
                    Some(protection_lock_reason(lang)),
                    started,
                );
            }
            let Some(new_port) =
                target_port.or_else(|| network::find_free_port(meta.settings.mixed_port))
            else {
                return finish_item(
                    planned,
                    FixItemStatus::Failed,
                    lang.text(
                        "未能找到可用本地混合端口。",
                        "Could not allocate an available local mixed port.",
                    ),
                    None,
                    started,
                );
            };
            match remote
                .request::<Value>(Command::Ports { mixed: new_port })
                .await
            {
                Ok(_) => finish_item(
                    planned,
                    FixItemStatus::Applied,
                    match lang {
                        Language::SimplifiedChinese => {
                            format!("已通过运行中的后台将混合端口切换为 {new_port}。")
                        }
                        _ => format!("Switched mixed_port to {new_port} via active backend."),
                    },
                    None,
                    started,
                ),
                Err(error) => finish_item(
                    planned,
                    FixItemStatus::Failed,
                    lang.text("切换混合端口失败。", "Failed to switch mixed_port."),
                    Some(format!("{error:#}")),
                    started,
                ),
            }
        }
        Ok(None) => {
            let root = ctx.data_root.clone();
            let result =
                tokio::task::spawn_blocking(move || -> Result<std::result::Result<u16, ()>> {
                    let store = Store::at(root)?;
                    let _owner = store.instance_lock()?;
                    let current = store.load_settings()?;
                    if current.claude_protection.is_some() {
                        return Ok(Err(()));
                    }
                    let new_port = target_port
                        .or_else(|| network::find_free_port(current.mixed_port))
                        .context("未能找到可用本地混合端口")?;
                    let next = Settings {
                        mixed_port: new_port,
                        ..current.clone()
                    };
                    current.require_settings_change(&next)?;
                    store.save_settings(&next)?;
                    Ok(Ok(new_port))
                })
                .await;

            match result {
                Ok(Ok(Ok(new_port))) => finish_item(
                    planned,
                    FixItemStatus::Applied,
                    match lang {
                        Language::SimplifiedChinese => {
                            format!("已离线将混合端口配置更新为 {new_port}。")
                        }
                        _ => format!("Updated offline settings mixed_port to {new_port}."),
                    },
                    None,
                    started,
                ),
                Ok(Ok(Err(()))) => finish_item(
                    planned,
                    FixItemStatus::Blocked,
                    lang.text(
                        "Claude 保护启用中，未更改混合端口。",
                        "Claude protection is active; mixed_port left unchanged.",
                    ),
                    Some(protection_lock_reason(lang)),
                    started,
                ),
                Ok(Err(error)) => finish_item(
                    planned,
                    FixItemStatus::Failed,
                    lang.text("更新混合端口失败。", "Failed to update mixed_port."),
                    Some(format!("{error:#}")),
                    started,
                ),
                Err(error) => finish_item(
                    planned,
                    FixItemStatus::Failed,
                    lang.text("端口修改任务异常中止。", "Port update task aborted."),
                    Some(error.to_string()),
                    started,
                ),
            }
        }
        Err(error) => finish_item(
            planned,
            FixItemStatus::Failed,
            lang.text(
                "向运行中的后台确认状态失败，未修改端口。",
                "Failed to query active backend before switching mixed_port.",
            ),
            Some(format!("{error:#}")),
            started,
        ),
    }
}

async fn fix_repair_system_proxy(
    ctx: &DoctorContext,
    probe: &runtime::BackendProbe,
    planned: &PlannedFix,
    lang: Language,
    started: Instant,
) -> FixItemResult {
    match refresh_live_meta(probe).await {
        Ok(Some((remote, meta))) => {
            if meta.settings.claude_protection.is_some() {
                return finish_item(
                    planned,
                    FixItemStatus::Blocked,
                    lang.text(
                        "Claude 保护启用中，未修改系统代理。",
                        "Claude protection is active; system proxy left unchanged.",
                    ),
                    Some(protection_lock_reason(lang)),
                    started,
                );
            }
            let result: Result<()> = async {
                if meta.running {
                    let desired = meta.settings.proxy_selection();
                    if matches!(
                        planned.check_code.as_deref(),
                        Some("system_proxy_drift" | "system_pac_partial")
                    ) {
                        let _: Value = remote
                            .request(Command::ProxySelection {
                                selection: ProxySelection {
                                    system_proxy: false,
                                    pac: false,
                                    tun: desired.tun,
                                },
                            })
                            .await?;
                    }
                    let _: Value = remote
                        .request(Command::ProxySelection { selection: desired })
                        .await?;
                } else {
                    let _: Value = remote
                        .request(Command::Proxy {
                            mode: ProxyMode::Off,
                        })
                        .await?;
                }
                Ok(())
            }
            .await;

            match result {
                Ok(()) => finish_item(
                    planned,
                    FixItemStatus::Applied,
                    lang.text(
                        "已通过运行中的后台重同步并修复系统代理设置。",
                        "Resynchronized system proxy settings through the active backend.",
                    ),
                    None,
                    started,
                ),
                Err(error) => finish_item(
                    planned,
                    FixItemStatus::Failed,
                    lang.text("修复系统代理失败。", "Failed to repair system proxy."),
                    Some(format!("{error:#}")),
                    started,
                ),
            }
        }
        Ok(None) => {
            let root = ctx.data_root.clone();
            let result = tokio::task::spawn_blocking(move || -> Result<(FixItemStatus, bool)> {
                let store = Store { root: root.clone() };
                if control::owner_locked(&store)? {
                    bail!("后台实例锁被占用但无法连接控制接口");
                }
                let _guard = if root.is_dir() {
                    Some(store.protection_transition_lock()?)
                } else {
                    None
                };
                if let Some(settings) = read_settings_if_present(&root)?
                    && settings.claude_protection.is_some()
                {
                    return Ok((FixItemStatus::Blocked, false));
                }
                let journal = root.join("system-proxy.json");
                if !journal.exists() {
                    return Ok((FixItemStatus::Skipped, false));
                }
                let restored = platform::restore(&journal)?;
                Ok((FixItemStatus::Applied, restored))
            })
            .await;

            match result {
                Ok(Ok((FixItemStatus::Applied, _))) => finish_item(
                    planned,
                    FixItemStatus::Applied,
                    lang.text(
                        "已根据恢复记录还原先前系统代理并清理 system-proxy.json。",
                        "Restored the saved system proxy settings and removed system-proxy.json.",
                    ),
                    None,
                    started,
                ),
                Ok(Ok((FixItemStatus::Skipped, _))) => finish_item(
                    planned,
                    FixItemStatus::Skipped,
                    lang.text(
                        "未发现 system-proxy.json 恢复记录，跳过清理。",
                        "No system-proxy.json recovery journal present; skipped.",
                    ),
                    None,
                    started,
                ),
                Ok(Ok((FixItemStatus::Blocked, _))) => finish_item(
                    planned,
                    FixItemStatus::Blocked,
                    lang.text(
                        "Claude 保护启用中，未恢复系统代理。",
                        "Claude protection is active; system proxy left unchanged.",
                    ),
                    Some(protection_lock_reason(lang)),
                    started,
                ),
                Ok(Ok(_)) => unreachable!(),
                Ok(Err(error)) => finish_item(
                    planned,
                    FixItemStatus::Failed,
                    lang.text(
                        "离线恢复系统代理失败。",
                        "Failed to restore system proxy offline.",
                    ),
                    Some(format!("{error:#}")),
                    started,
                ),
                Err(error) => finish_item(
                    planned,
                    FixItemStatus::Failed,
                    lang.text(
                        "系统代理修复任务中止。",
                        "System proxy repair task aborted.",
                    ),
                    Some(error.to_string()),
                    started,
                ),
            }
        }
        Err(error) => finish_item(
            planned,
            FixItemStatus::Failed,
            lang.text(
                "向运行中的后台确认状态失败，未修改系统代理。",
                "Failed to query active backend before repairing system proxy.",
            ),
            Some(format!("{error:#}")),
            started,
        ),
    }
}

async fn fix_refresh_geo(
    ctx: &DoctorContext,
    probe: &runtime::BackendProbe,
    planned: &PlannedFix,
    lang: Language,
    started: Instant,
) -> FixItemResult {
    match refresh_live_meta(probe).await {
        Ok(Some((remote, meta))) => {
            if meta.settings.claude_protection.is_some() {
                return finish_item(
                    planned,
                    FixItemStatus::Blocked,
                    lang.text(
                        "Claude 保护启用中，禁止更新或重装 Geo 数据。",
                        "Claude protection is active; Geo refresh is blocked.",
                    ),
                    Some(protection_lock_reason(lang)),
                    started,
                );
            }
            match remote.request::<Value>(Command::GeoUpdate).await {
                Ok(_) => finish_item(
                    planned,
                    FixItemStatus::Applied,
                    lang.text(
                        "已通过运行中的后台完成 Geo 数据恢复与更新。",
                        "Refreshed Geo database via active backend.",
                    ),
                    None,
                    started,
                ),
                Err(error) => finish_item(
                    planned,
                    FixItemStatus::Failed,
                    lang.text("在线更新 Geo 数据失败。", "Failed to update Geo assets."),
                    Some(format!("{error:#}")),
                    started,
                ),
            }
        }
        Ok(None) => fix_refresh_geo_offline(ctx, planned, lang, started).await,
        Err(error) => finish_item(
            planned,
            FixItemStatus::Failed,
            lang.text(
                "向后台查询状态失败，无法更新 Geo 数据。",
                "Failed to query backend before Geo refresh.",
            ),
            Some(format!("{error:#}")),
            started,
        ),
    }
}

async fn fix_refresh_geo_offline(
    ctx: &DoctorContext,
    planned: &PlannedFix,
    lang: Language,
    started: Instant,
) -> FixItemResult {
    let root = ctx.data_root.clone();
    let explicit_resources = ctx.explicit_resources.clone();
    let recover_and_seed = tokio::task::spawn_blocking(
        move || -> Result<std::result::Result<(Option<assets::GeoSource>, bool), ()>> {
            let store = Store::at(root)?;
            let _owner = store.instance_lock()?;
            let settings = store.load_settings()?;
            if settings.claude_protection.is_some() {
                return Ok(Err(()));
            }
            let runtime_dir = store.root.join("runtime");
            assets::recover(&runtime_dir)?;
            if assets::verify_geo(&runtime_dir).is_ok() {
                return Ok(Ok((None, true)));
            }
            if let Some(resources) = explicit_resources.or_else(|| assets::discover().ok())
                && assets::core_path(&resources).is_ok()
                && assets::seed(&resources, &runtime_dir, false).is_ok()
                && assets::verify_geo(&runtime_dir).is_ok()
            {
                return Ok(Ok((None, true)));
            }
            Ok(Ok((Some(settings.geo_source), false)))
        },
    )
    .await;

    let (source, already_valid) = match recover_and_seed {
        Ok(Ok(Ok((source, valid)))) => (source, valid),
        Ok(Ok(Err(()))) => {
            return finish_item(
                planned,
                FixItemStatus::Blocked,
                lang.text(
                    "Claude 保护启用中，禁止修复 Geo 数据。",
                    "Claude protection is active; Geo repair is blocked.",
                ),
                Some(protection_lock_reason(lang)),
                started,
            );
        }
        Ok(Err(error)) => {
            return finish_item(
                planned,
                FixItemStatus::Failed,
                lang.text(
                    "离线恢复或回滚 Geo 数据事务失败。",
                    "Failed to recover Geo transaction offline.",
                ),
                Some(format!("{error:#}")),
                started,
            );
        }
        Err(error) => {
            return finish_item(
                planned,
                FixItemStatus::Failed,
                lang.text("Geo 修复任务异常中止。", "Geo repair task aborted."),
                Some(error.to_string()),
                started,
            );
        }
    };

    if already_valid {
        return finish_item(
            planned,
            FixItemStatus::Applied,
            lang.text(
                "已从恢复事务或安装包资源离线恢复完整的 Geo 数据。",
                "Restored valid Geo assets offline from recovery state or bundled resources.",
            ),
            None,
            started,
        );
    }

    let source = source.unwrap_or(assets::GeoSource::MetaCubeX);
    let runtime_dir = ctx.data_root.join("runtime");
    let staging = match tempfile::Builder::new()
        .prefix(".geo-doctor-")
        .tempdir_in(&runtime_dir)
    {
        Ok(dir) => dir,
        Err(error) => {
            return finish_item(
                planned,
                FixItemStatus::Failed,
                lang.text(
                    "创建 Geo 临时下载目录失败。",
                    "Failed to create temporary Geo staging directory.",
                ),
                Some(error.to_string()),
                started,
            );
        }
    };

    if let Err(error) = assets::download_geo_for(source, staging.path(), None).await {
        return finish_item(
            planned,
            FixItemStatus::Failed,
            lang.text(
                "离线修复失败，且无本地可用资源；在线下载 Geo 数据也失败。",
                "Local Geo recovery incomplete and direct Geo download failed.",
            ),
            Some(format!("{error:#}")),
            started,
        );
    }

    let root = ctx.data_root.clone();
    let install_result = tokio::task::spawn_blocking(move || -> Result<()> {
        let store = Store::at(root)?;
        let _owner = store.instance_lock()?;
        store.load_settings()?.require_mutable()?;
        let runtime_dir = store.root.join("runtime");
        assets::begin_install(staging.path(), &runtime_dir)?;
        assets::commit(&runtime_dir)?;
        assets::verify_geo(&runtime_dir)?;
        Ok(())
    })
    .await;

    match install_result {
        Ok(Ok(())) => finish_item(
            planned,
            FixItemStatus::Applied,
            lang.text(
                "已下载并提交安装最新的 Geo 数据文件。",
                "Downloaded and committed updated Geo assets.",
            ),
            None,
            started,
        ),
        Ok(Err(error)) => finish_item(
            planned,
            FixItemStatus::Failed,
            lang.text(
                "提交 Geo 数据安装失败。",
                "Failed to commit downloaded Geo assets.",
            ),
            Some(format!("{error:#}")),
            started,
        ),
        Err(error) => finish_item(
            planned,
            FixItemStatus::Failed,
            lang.text("Geo 安装提交中止。", "Geo install commit task aborted."),
            Some(error.to_string()),
            started,
        ),
    }
}

async fn fix_restart_core(
    probe: &runtime::BackendProbe,
    planned: &PlannedFix,
    lang: Language,
    started: Instant,
) -> FixItemResult {
    let Ok(Some((remote, meta))) = refresh_live_meta(probe).await else {
        return finish_item(
            planned,
            FixItemStatus::Failed,
            lang.text(
                "后台控制接口不可达，无法自动重启或拉起内核；请先运行 peko-cli start。",
                "Backend control interface is unreachable; run peko-cli start manually.",
            ),
            None,
            started,
        );
    };

    if !meta.running {
        match remote.request::<Value>(Command::Start).await {
            Ok(_) => finish_item(
                planned,
                FixItemStatus::Applied,
                lang.text(
                    "已向后台发送启动指令，重新拉起内核。",
                    "Started the core via the active backend.",
                ),
                None,
                started,
            ),
            Err(error) => finish_item(
                planned,
                FixItemStatus::Failed,
                lang.text("启动内核失败。", "Failed to start core."),
                Some(format!("{error:#}")),
                started,
            ),
        }
    } else if meta.settings.claude_protection.is_some() {
        finish_item(
            planned,
            FixItemStatus::Blocked,
            lang.text(
                "Claude 保护启用期间禁止直接重启运行中的内核。",
                "Restarting a running core is blocked while Claude protection is active.",
            ),
            Some(protection_lock_reason(lang)),
            started,
        )
    } else {
        match remote.request::<Value>(Command::Restart).await {
            Ok(_) => finish_item(
                planned,
                FixItemStatus::Applied,
                lang.text("已重新启动内核。", "Restarted the core."),
                None,
                started,
            ),
            Err(error) => finish_item(
                planned,
                FixItemStatus::Failed,
                lang.text("重启内核失败。", "Failed to restart core."),
                Some(format!("{error:#}")),
                started,
            ),
        }
    }
}

async fn fix_resolve_autostart(
    ctx: &DoctorContext,
    planned: &PlannedFix,
    lang: Language,
    started: Instant,
) -> FixItemResult {
    let root = ctx.data_root.clone();
    let explicit_resources = ctx.explicit_resources.clone();
    let result = tokio::task::spawn_blocking(move || -> Result<FixItemStatus> {
        let store = Store { root: root.clone() };
        let _guard = if root.is_dir() {
            Some(store.protection_transition_lock()?)
        } else {
            None
        };
        if let Some(settings) = read_settings_if_present(&root)?
            && settings.claude_protection.is_some()
        {
            return Ok(FixItemStatus::Blocked);
        }

        #[cfg(windows)]
        {
            platform::headless_startup(&root, explicit_resources.as_deref(), Some(false))?;
            Ok(FixItemStatus::Applied)
        }

        #[cfg(target_os = "linux")]
        {
            let _ = explicit_resources;
            let unit_path = platform::cli_service::path()?;
            if !unit_path.exists() {
                return Ok(FixItemStatus::Skipped);
            }
            let _ = run_systemctl_user(&["--user", "disable", "peko-cli.service"]);
            if unit_path.exists() {
                std::fs::remove_file(&unit_path)?;
            }
            let _ = run_systemctl_user(&["--user", "daemon-reload"]);
            Ok(FixItemStatus::Applied)
        }

        #[cfg(target_os = "macos")]
        {
            let _ = explicit_resources;
            let plist = macos_cli_plist_path()?;
            if !plist.exists() {
                return Ok(FixItemStatus::Skipped);
            }
            std::fs::remove_file(&plist)?;
            Ok(FixItemStatus::Applied)
        }

        #[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
        {
            let _ = explicit_resources;
            Ok(FixItemStatus::Skipped)
        }
    })
    .await;

    match result {
        Ok(Ok(FixItemStatus::Applied)) => finish_item(
            planned,
            FixItemStatus::Applied,
            lang.text(
                "已移除重复的 CLI 登录自启项，保留桌面客户端开机自启。",
                "Removed the duplicate CLI login startup entry while keeping desktop autostart.",
            ),
            None,
            started,
        ),
        Ok(Ok(FixItemStatus::Skipped)) => finish_item(
            planned,
            FixItemStatus::Skipped,
            lang.text(
                "未发现冲突的 CLI 登录自启配置，已跳过。",
                "No conflicting CLI login startup configuration found; skipped.",
            ),
            None,
            started,
        ),
        Ok(Ok(FixItemStatus::Blocked)) => finish_item(
            planned,
            FixItemStatus::Blocked,
            lang.text(
                "Claude 保护启用中，禁止修改开机自启服务。",
                "Claude protection is active; login autostart changes are blocked.",
            ),
            Some(protection_lock_reason(lang)),
            started,
        ),
        Ok(Ok(_)) => unreachable!(),
        Ok(Err(error)) => finish_item(
            planned,
            FixItemStatus::Failed,
            lang.text(
                "解除自启冲突失败。",
                "Failed to resolve duplicate login autostart.",
            ),
            Some(format!("{error:#}")),
            started,
        ),
        Err(error) => finish_item(
            planned,
            FixItemStatus::Failed,
            lang.text(
                "自启去重任务中止。",
                "Autostart conflict resolution aborted.",
            ),
            Some(error.to_string()),
            started,
        ),
    }
}

async fn fix_sync_service(
    ctx: &DoctorContext,
    probe: &runtime::BackendProbe,
    planned: &PlannedFix,
    lang: Language,
    started: Instant,
) -> FixItemResult {
    let live_meta = match refresh_live_meta(probe).await {
        Ok(pair) => pair,
        Err(error) => {
            return finish_item(
                planned,
                FixItemStatus::Failed,
                lang.text(
                    "向后台确认状态失败，未同步自启路径。",
                    "Failed to query backend before syncing startup paths.",
                ),
                Some(format!("{error:#}")),
                started,
            );
        }
    };
    if let Some((_, meta)) = &live_meta
        && meta.settings.claude_protection.is_some()
    {
        return finish_item(
            planned,
            FixItemStatus::Blocked,
            lang.text(
                "Claude 保护启用中，禁止修改自启或服务路径。",
                "Claude protection is active; startup and service changes are blocked.",
            ),
            Some(protection_lock_reason(lang)),
            started,
        );
    }

    let root = ctx.data_root.clone();
    let res = ctx.explicit_resources.clone();
    let sync_result =
        tokio::task::spawn_blocking(move || -> Result<std::result::Result<(bool, bool), ()>> {
            let store = Store { root: root.clone() };
            let _guard = if root.is_dir() {
                Some(store.protection_transition_lock()?)
            } else {
                None
            };
            if let Some(settings) = read_settings_if_present(&root)?
                && settings.claude_protection.is_some()
            {
                return Ok(Err(()));
            }

            let (needs_desktop_resync, synced_cli) = {
                #[cfg(windows)]
                {
                    let (desktop_mismatch, cli_mismatch) =
                        platform::autostart_path_mismatch(&root, res.as_deref());
                    if cli_mismatch {
                        platform::headless_startup(&root, res.as_deref(), Some(true))?;
                    }
                    (desktop_mismatch, cli_mismatch)
                }

                #[cfg(target_os = "linux")]
                {
                    let diag = platform::desktop_startup_diagnostics();
                    let desktop = diag["autostart"]["exists"] == true
                        && diag["autostart"]["matches_current_launcher"] == false;
                    let mut cli_done = false;
                    let unit_path = platform::cli_service::path()?;
                    if unit_path.is_file() {
                        let cli = runtime::cli_executable()
                            .context("无法定位当前 peko-cli 可执行文件用于更新 systemd 服务")?;
                        let expected =
                            platform::cli_service::definition(&cli, &root, res.as_deref())?;
                        let current = std::fs::read_to_string(&unit_path)?;
                        if current != expected {
                            peko_client_core::config::atomic_write(
                                &unit_path,
                                expected.as_bytes(),
                            )?;
                            run_systemctl_user(&["--user", "daemon-reload"])?;
                            run_systemctl_user(&["--user", "enable", "peko-cli.service"])?;
                            cli_done = true;
                        }
                    }
                    (desktop, cli_done)
                }

                #[cfg(target_os = "macos")]
                {
                    let mut desktop = false;
                    if let Some(home) = std::env::var_os("HOME") {
                        let desktop_plist = std::path::PathBuf::from(home)
                            .join("Library/LaunchAgents/org.peko.desktop.plist");
                        if desktop_plist.exists()
                            && matches!(platform::autostart_enabled(), Ok(false))
                        {
                            desktop = true;
                        }
                    }
                    let mut cli_done = false;
                    let plist_path = macos_cli_plist_path()?;
                    if plist_path.is_file() {
                        let cli = runtime::cli_executable()
                            .context("无法定位当前 peko-cli 可执行文件用于更新 LaunchAgent")?;
                        let canonical = cli.canonicalize()?;
                        let expected = macos_cli_plist_content(&canonical, &root, res.as_deref())?;
                        let current = std::fs::read_to_string(&plist_path)?;
                        if current != expected {
                            peko_client_core::config::atomic_write(
                                &plist_path,
                                expected.as_bytes(),
                            )?;
                            cli_done = true;
                        }
                    }
                    (desktop, cli_done)
                }

                #[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
                {
                    (false, false)
                }
            };

            Ok(Ok((needs_desktop_resync, synced_cli)))
        })
        .await;

    let (needs_desktop_resync, synced_cli) = match sync_result {
        Ok(Ok(Ok(pair))) => pair,
        Ok(Ok(Err(()))) => {
            return finish_item(
                planned,
                FixItemStatus::Blocked,
                lang.text(
                    "Claude 保护启用中，未同步自启配置。",
                    "Claude protection is active; startup sync is blocked.",
                ),
                Some(protection_lock_reason(lang)),
                started,
            );
        }
        Ok(Err(error)) => {
            return finish_item(
                planned,
                FixItemStatus::Failed,
                lang.text("同步登录服务配置失败。", "Failed to sync CLI service path."),
                Some(format!("{error:#}")),
                started,
            );
        }
        Err(error) => {
            return finish_item(
                planned,
                FixItemStatus::Failed,
                lang.text("服务同步任务中止。", "Service sync task aborted."),
                Some(error.to_string()),
                started,
            );
        }
    };

    let mut synced_desktop = false;
    if needs_desktop_resync {
        let res = if let Some((remote, _)) = live_meta {
            remote
                .request::<Value>(Command::Autostart {
                    enabled: Some(true),
                })
                .await
                .map(|_| ())
        } else {
            tokio::task::spawn_blocking(|| platform::set_autostart(true))
                .await
                .map_err(|error| anyhow!("桌面自启同步任务中止：{error}"))
                .and_then(|res| res)
        };
        match res {
            Ok(()) => synced_desktop = true,
            Err(error) => {
                return finish_item(
                    planned,
                    FixItemStatus::Failed,
                    lang.text(
                        "同步桌面开机自启路径失败。",
                        "Failed to resync desktop autostart path.",
                    ),
                    Some(format!("{error:#}")),
                    started,
                );
            }
        }
    }

    if synced_desktop || synced_cli {
        finish_item(
            planned,
            FixItemStatus::Applied,
            lang.text(
                "已将开机自启与后台服务路径重新同步到当前安装位置。",
                "Resynchronized login autostart and background service paths to the current executable.",
            ),
            None,
            started,
        )
    } else {
        finish_item(
            planned,
            FixItemStatus::Skipped,
            lang.text(
                "未检测到需要重新同步的自启路径漂移，已跳过。",
                "No stale autostart or service path found; skipped.",
            ),
            None,
            started,
        )
    }
}

async fn fix_privilege_tun_env(
    ctx: &DoctorContext,
    request: &FixRequest,
    probe: &runtime::BackendProbe,
    planned: &PlannedFix,
    lang: Language,
    started: Instant,
) -> FixItemResult {
    if !request.allow_privileged {
        return finish_item(
            planned,
            FixItemStatus::Blocked,
            lang.text(
                "该修复项需要管理员权限；传入 --allow-privileged 并确认后方可执行。",
                "This fix requires administrator privileges; pass --allow-privileged and confirm to run.",
            ),
            None,
            started,
        );
    }

    if let Ok(Some((_, meta))) = refresh_live_meta(probe).await
        && meta.settings.claude_protection.is_some()
    {
        return finish_item(
            planned,
            FixItemStatus::Blocked,
            lang.text(
                "Claude 保护启用中，禁止变更 TUN 助手与系统授权。",
                "Claude protection is active; TUN helper authorization is blocked.",
            ),
            Some(protection_lock_reason(lang)),
            started,
        );
    }

    let root = ctx.data_root.clone();
    let explicit_resources = ctx.explicit_resources.clone();
    let result = tokio::task::spawn_blocking(move || -> Result<FixItemStatus> {
        let store = Store { root: root.clone() };
        let _guard = if root.is_dir() {
            Some(store.protection_transition_lock()?)
        } else {
            None
        };
        if let Some(settings) = read_settings_if_present(&root)?
            && settings.claude_protection.is_some()
        {
            return Ok(FixItemStatus::Blocked);
        }

        #[cfg(windows)]
        {
            let resources = match explicit_resources {
                Some(path) => path,
                None => assets::discover()?,
            };
            let launcher = resources.with_file_name("peko-tun-launcher.exe");
            ensure!(
                launcher.is_file(),
                "安装包缺少 peko-tun-launcher.exe，无法注册 Windows TUN 服务"
            );
            platform::windows_service::ensure_available(&launcher, true)?;
            Ok(FixItemStatus::Applied)
        }

        #[cfg(target_os = "linux")]
        {
            use std::io::IsTerminal;
            let resources = match explicit_resources {
                Some(path) => path,
                None => assets::discover()?,
            };
            let core = assets::core_path(&resources)?;
            if std::io::stdin().is_terminal() {
                platform::authorize_tun_terminal(&core)?;
            } else {
                platform::authorize_tun(&core)?;
            }
            Ok(FixItemStatus::Applied)
        }

        #[cfg(target_os = "macos")]
        {
            let _ = explicit_resources;
            platform::macos::service::ensure_available(true)?;
            Ok(FixItemStatus::Applied)
        }

        #[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
        {
            let _ = explicit_resources;
            Ok(FixItemStatus::Skipped)
        }
    })
    .await;

    match result {
        Ok(Ok(FixItemStatus::Applied)) => finish_item(
            planned,
            FixItemStatus::Applied,
            lang.text(
                "已完成 TUN 权限授权或助手服务注册。",
                "Completed TUN helper authorization and service setup.",
            ),
            None,
            started,
        ),
        Ok(Ok(FixItemStatus::Blocked)) => finish_item(
            planned,
            FixItemStatus::Blocked,
            lang.text(
                "Claude 保护启用中，禁止变更 TUN 助手与系统授权。",
                "Claude protection is active; TUN helper authorization is blocked.",
            ),
            Some(protection_lock_reason(lang)),
            started,
        ),
        Ok(Ok(FixItemStatus::Skipped)) => finish_item(
            planned,
            FixItemStatus::Skipped,
            lang.text(
                "当前平台不支持该特权修复项，已跳过。",
                "Privileged TUN setup is unsupported on this platform; skipped.",
            ),
            None,
            started,
        ),
        Ok(Ok(_)) => unreachable!(),
        Ok(Err(error)) => finish_item(
            planned,
            FixItemStatus::Failed,
            lang.text(
                "特权 TUN 环境授权或修复失败。",
                "Privileged TUN authorization failed.",
            ),
            Some(format!("{error:#}")),
            started,
        ),
        Err(error) => finish_item(
            planned,
            FixItemStatus::Failed,
            lang.text("TUN 授权任务异常中止。", "TUN authorization task aborted."),
            Some(error.to_string()),
            started,
        ),
    }
}

#[cfg(target_os = "linux")]
fn run_systemctl_user(args: &[&str]) -> Result<()> {
    let status = std::process::Command::new("systemctl")
        .args(args)
        .status()
        .context("无法调用 systemctl --user")?;
    ensure!(status.success(), "systemctl --user 操作失败");
    Ok(())
}

#[cfg(target_os = "macos")]
fn macos_cli_plist_path() -> Result<std::path::PathBuf> {
    let home = std::env::var_os("HOME").context("无法确定用户主目录")?;
    Ok(std::path::PathBuf::from(home).join("Library/LaunchAgents/org.peko.cli.plist"))
}

#[cfg(target_os = "macos")]
fn macos_cli_plist_content(
    executable: &Path,
    data: &Path,
    resources: Option<&Path>,
) -> Result<String> {
    let mut argv = vec![
        executable.to_string_lossy().into_owned(),
        "run".into(),
        "--data-dir".into(),
        data.to_string_lossy().into_owned(),
    ];
    if let Some(resources) = resources {
        argv.extend([
            "--resources".into(),
            resources.to_string_lossy().into_owned(),
        ]);
    }
    ensure!(
        argv.iter().all(|s| !s.contains(['\0', '\n', '\r'])),
        "服务路径不能包含控制字符"
    );
    let xml = |s: &str| {
        s.replace('&', "&amp;")
            .replace('<', "&lt;")
            .replace('>', "&gt;")
            .replace('"', "&quot;")
            .replace('\'', "&apos;")
    };
    let arguments = argv
        .iter()
        .map(|s| format!("<string>{}</string>", xml(s)))
        .collect::<String>();
    Ok(format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?><plist version=\"1.0\"><dict><key>Label</key><string>org.peko.cli</string><key>ProgramArguments</key><array>{arguments}</array><key>RunAtLoad</key><true/><key>ProcessType</key><string>Background</string></dict></plist>\n"
    ))
}
