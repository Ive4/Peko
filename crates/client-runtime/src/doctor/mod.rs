//! Desktop and CLI runtime doctor probes and concurrent runner.
mod fix;
mod install;
mod network;
mod online;
mod privilege;
mod runtime;
mod storage;

pub use fix::{fix, fix_with_callback};
pub use peko_client_core::doctor::*;

use std::{path::PathBuf, time::Instant};
use tokio::sync::mpsc;

#[derive(Debug, Clone)]
pub struct DoctorContext {
    pub data_root: PathBuf,
    pub explicit_resources: Option<PathBuf>,
    pub options: DoctorOptions,
}

pub async fn run(ctx: DoctorContext) -> DoctorReport {
    run_with_callback(ctx, |_| {}).await
}

pub async fn run_with_callback(
    ctx: DoctorContext,
    mut on_check: impl FnMut(&CheckResult),
) -> DoctorReport {
    let started = Instant::now();
    let lang = ctx.options.language;
    let data_root = ctx.data_root.clone();
    let explicit_resources = ctx.explicit_resources.clone();

    let (resources_pair, core_files_result, probe) = tokio::join!(
        install::check_resources(explicit_resources.as_deref(), lang),
        tokio::task::spawn_blocking({
            let root = data_root.clone();
            move || rules::check_core_files(&root, lang)
        }),
        runtime::probe_backend(&data_root),
    );
    let (resources_check, resources_path) = resources_pair;
    let (core_files_check, disk_settings, disk_profiles) = match core_files_result {
        Ok(tuple) => tuple,
        Err(error) => (
            CheckResult::issue(
                "storage.core_files",
                Category::Storage,
                lang.text("核心配置文件与权限", "Core config files and permissions"),
                Status::Unknown,
                format!("配置文件检查中止：{error}"),
                "core_files_check_aborted",
                0,
            ),
            None,
            None,
        ),
    };
    let effective_settings = probe
        .meta
        .as_ref()
        .map(|meta| &meta.settings)
        .or(disk_settings.as_ref());

    let (tx, mut rx) = mpsc::unbounded_channel::<CheckResult>();
    let emit = |tx: &mpsc::UnboundedSender<CheckResult>, check: CheckResult| {
        let _ = tx.send(check);
    };

    let runner = async {
        let tx = tx;
        let run_install = async {
            if !ctx.options.includes(Category::Install) {
                return;
            }
            emit(&tx, resources_check.clone());
            let (core_bin, geodata, update_fail) = tokio::join!(
                install::check_core_binary(resources_path.as_ref().map(|p| p.as_path()), lang),
                tokio::task::spawn_blocking({
                    let runtime = data_root.join("runtime");
                    move || rules::check_geodata(&runtime, lang)
                }),
                tokio::task::spawn_blocking({
                    let root = data_root.clone();
                    move || rules::check_update_failure(&root, lang)
                }),
            );
            emit(&tx, core_bin);
            if let Ok(check) = geodata {
                emit(&tx, check);
            }
            if let Ok(check) = update_fail {
                emit(&tx, check);
            }
        };

        let run_storage = async {
            if !ctx.options.includes(Category::Storage) {
                return;
            }
            emit(&tx, core_files_check.clone());
            let (data_dir, profile_state, effective_cfg, config_perf) = tokio::join!(
                storage::check_data_dir(&data_root, lang),
                tokio::task::spawn_blocking({
                    let root = data_root.clone();
                    let settings = effective_settings.cloned();
                    let profiles = disk_profiles.clone();
                    move || {
                        rules::check_profile_state(
                            &root,
                            settings.as_ref(),
                            profiles.as_deref(),
                            lang,
                        )
                    }
                }),
                storage::check_effective_config(
                    &data_root,
                    probe.remote.as_ref(),
                    effective_settings,
                    disk_profiles.as_deref(),
                    lang,
                ),
                tokio::task::spawn_blocking({
                    let root = data_root.clone();
                    let settings = effective_settings.cloned();
                    move || rules::check_config_performance(&root, settings.as_ref(), lang)
                }),
            );
            emit(&tx, data_dir);
            if let Ok(check) = profile_state {
                emit(&tx, check);
            }
            emit(&tx, effective_cfg);
            if let Ok(check) = config_perf {
                emit(&tx, check);
            }
        };

        let cli_service_future =
            runtime::inspect_cli_service(&data_root, explicit_resources.as_deref(), &probe, lang);

        let run_runtime_and_privilege = async {
            let include_runtime = ctx.options.includes(Category::Runtime);
            let include_privilege = ctx.options.includes(Category::Privilege);
            if !include_runtime && !include_privilege {
                return;
            }
            if include_runtime {
                emit(&tx, runtime::check_backend(&probe, lang));
            }
            let (
                (service_check, cli_state),
                core_check,
                startup_check,
                startup_perf_check,
                protection_check,
            ) = tokio::join!(
                cli_service_future,
                async {
                    if include_runtime {
                        Some(runtime::check_core(&probe, lang).await)
                    } else {
                        None
                    }
                },
                async {
                    if include_runtime {
                        let root = data_root.clone();
                        let running = probe.core_running();
                        tokio::task::spawn_blocking(move || {
                            rules::check_startup_failure(&root, running, lang)
                        })
                        .await
                        .ok()
                    } else {
                        None
                    }
                },
                async {
                    if include_runtime {
                        let root = data_root.clone();
                        tokio::task::spawn_blocking(move || {
                            rules::check_startup_performance(&root, lang)
                        })
                        .await
                        .ok()
                    } else {
                        None
                    }
                },
                async {
                    if include_runtime {
                        Some(rules::check_protection_state(effective_settings, lang))
                    } else {
                        None
                    }
                },
            );
            if include_runtime {
                emit(&tx, service_check);
                if let Some(check) = core_check {
                    emit(&tx, check);
                }
                if let Some(check) = startup_check {
                    emit(&tx, check);
                }
                if let Some(check) = startup_perf_check {
                    emit(&tx, check);
                }
                if let Some(check) = protection_check {
                    emit(&tx, check);
                }
            }
            if include_privilege {
                let (tun_check, autostart_check, tray_check) = tokio::join!(
                    privilege::check_tun_privilege(
                        resources_path.as_ref().ok().map(|p| p.as_path()),
                        effective_settings,
                        lang,
                    ),
                    privilege::check_autostart(
                        &data_root,
                        explicit_resources.as_deref(),
                        cli_state,
                        lang,
                    ),
                    privilege::check_desktop_tray(&data_root, lang),
                );
                emit(&tx, tun_check);
                emit(&tx, autostart_check);
                emit(&tx, tray_check);
            }
        };

        let run_network = async {
            if !ctx.options.includes(Category::Network) {
                return;
            }
            let mixed_port = effective_settings.map(|s| s.mixed_port);
            let (port_check, proxy_check, tun_check, dns_check) = tokio::join!(
                network::check_mixed_port(&probe, effective_settings, lang),
                network::check_proxy_drift(&data_root, &probe, effective_settings, lang),
                network::check_tun_routes(
                    &data_root,
                    &probe,
                    effective_settings,
                    ctx.options.all_users,
                    lang,
                ),
                network::check_dns_coexistence(effective_settings, lang),
            );
            emit(&tx, port_check);
            emit(&tx, proxy_check);
            emit(
                &tx,
                rules::check_env_proxy_conflict(mixed_port, |k| std::env::var(k).ok(), lang),
            );
            emit(&tx, tun_check);
            emit(&tx, dns_check);
        };

        let run_online = async {
            if !ctx.options.includes(Category::Online) {
                return;
            }
            for check in online::check(&data_root, &probe, &ctx.options).await {
                emit(&tx, check);
            }
        };

        tokio::join!(
            run_install,
            run_storage,
            run_runtime_and_privilege,
            run_network,
            run_online,
        );
        drop(tx);
    };

    let mut checks = Vec::new();
    let collector = async {
        while let Some(check) = rx.recv().await {
            on_check(&check);
            checks.push(check);
        }
    };

    tokio::join!(runner, collector);

    DoctorReport::from_checks(
        checks,
        ctx.options.runs_online(),
        started.elapsed().as_millis() as u64,
        lang,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Settings;
    use crate::engine::ProxyMode;
    use peko_client_core::claude_check::protection::{Previous, Protection};
    use peko_client_core::config::Language;
    use std::sync::Arc;

    #[tokio::test]
    async fn nonexistent_data_root_remains_nonexistent() {
        let temporary = tempfile::tempdir().unwrap();
        let root = temporary.path().join("absent-doctor-root");
        let report = run(DoctorContext {
            data_root: root.clone(),
            explicit_resources: None,
            options: DoctorOptions {
                categories: Some(vec![
                    Category::Storage,
                    Category::Runtime,
                    Category::Network,
                ]),
                ..Default::default()
            },
        })
        .await;
        assert!(!root.exists());
        assert!(report.checks.iter().any(|c| c.id == "storage.data_dir"));
    }

    #[tokio::test]
    async fn stale_control_endpoint_warns_without_deleting_file() {
        let temporary = tempfile::tempdir().unwrap();
        let root = temporary.path();
        let control = root.join("control.json");
        std::fs::write(
            &control,
            serde_json::to_vec(&serde_json::json!({
                "protocol": crate::control::PROTOCOL,
                "port": 65531,
                "pid": 999_999,
                "owner": "daemon",
                "token": "0".repeat(64)
            }))
            .unwrap(),
        )
        .unwrap();
        let report = run(DoctorContext {
            data_root: root.to_path_buf(),
            explicit_resources: None,
            options: DoctorOptions {
                categories: Some(vec![Category::Runtime]),
                language: Language::English,
                ..Default::default()
            },
        })
        .await;
        let backend = report
            .checks
            .iter()
            .find(|c| c.id == "runtime.backend")
            .unwrap();
        assert_eq!(backend.status, Status::Warn);
        assert_eq!(backend.code.as_deref(), Some("stale_control_endpoint"));
        assert_eq!(
            backend
                .remediation
                .as_ref()
                .and_then(|r| r.fix_id.as_deref()),
            Some("runtime.clean_stale_endpoint")
        );
        assert!(control.exists());
    }

    #[tokio::test]
    async fn occupied_mixed_port_reports_failure_and_suggests_alternative() {
        let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let occupied = listener.local_addr().unwrap().port();
        let temporary = tempfile::tempdir().unwrap();
        let root = temporary.path();
        let store = crate::config::Store {
            root: root.to_path_buf(),
        };
        let settings = Settings {
            mixed_port: occupied,
            ..Default::default()
        };
        store.save_settings(&settings).unwrap();

        let report = run(DoctorContext {
            data_root: root.to_path_buf(),
            explicit_resources: None,
            options: DoctorOptions {
                categories: Some(vec![Category::Network]),
                language: Language::English,
                ..Default::default()
            },
        })
        .await;
        drop(listener);

        let check = report
            .checks
            .iter()
            .find(|c| c.id == "network.mixed_port")
            .unwrap();
        assert_eq!(check.status, Status::Fail);
        assert_eq!(check.code.as_deref(), Some("mixed_port_in_use"));
        assert!(
            check
                .remediation
                .as_ref()
                .and_then(|r| r.action_target.as_ref())
                .is_some()
        );
    }

    #[tokio::test]
    async fn orphaned_proxy_journal_is_reported_and_preserved_untouched() {
        let temporary = tempfile::tempdir().unwrap();
        let root = temporary.path();
        let journal = root.join("system-proxy.json");
        let bytes = br#"{"original":{},"owned":{"ProxyEnable":{"Number":1}},"pac_url":null,"previous_pac":null}"#;
        std::fs::write(&journal, bytes).unwrap();
        let report = run(DoctorContext {
            data_root: root.to_path_buf(),
            explicit_resources: None,
            options: DoctorOptions {
                categories: Some(vec![Category::Network]),
                language: Language::English,
                ..Default::default()
            },
        })
        .await;
        let check = report
            .checks
            .iter()
            .find(|c| c.id == "network.proxy_drift")
            .unwrap();
        assert_eq!(check.status, Status::Warn);
        assert_eq!(check.code.as_deref(), Some("proxy_journal_orphaned"));
        assert_eq!(std::fs::read(&journal).unwrap(), bytes);
    }

    #[tokio::test]
    async fn online_dns_compare_is_skipped_under_claude_protection() {
        let temporary = tempfile::tempdir().unwrap();
        let root = temporary.path();
        let store = crate::config::Store {
            root: root.to_path_buf(),
        };
        let profile_id = uuid::Uuid::new_v4().to_string();
        let settings = Settings {
            active_profile: Some(profile_id.clone()),
            claude_protection: Some(Arc::new(Protection::new(
                profile_id,
                "node".into(),
                Previous {
                    mode: "rule".into(),
                    proxy_mode: ProxyMode::Off,
                    selectors: Default::default(),
                },
            ))),
            ..Default::default()
        };
        store.save_settings(&settings).unwrap();

        let report = run(DoctorContext {
            data_root: root.to_path_buf(),
            explicit_resources: None,
            options: DoctorOptions {
                online: true,
                categories: Some(vec![Category::Online]),
                language: Language::English,
                ..Default::default()
            },
        })
        .await;
        let dns = report
            .checks
            .iter()
            .find(|c| c.id == "online.dns_compare")
            .unwrap();
        assert_eq!(dns.status, Status::Skipped);
        assert_eq!(dns.code.as_deref(), Some("protection_restricted"));
    }

    #[tokio::test]
    async fn fix_dry_run_makes_zero_mutations_and_plans_clean_stale_endpoint() {
        let temporary = tempfile::tempdir().unwrap();
        let root = temporary.path();
        let control = root.join("control.json");
        let bytes = serde_json::to_vec(&serde_json::json!({
            "protocol": crate::control::PROTOCOL,
            "port": 65531,
            "pid": 999_999,
            "owner": "daemon",
            "token": "0".repeat(64)
        }))
        .unwrap();
        std::fs::write(&control, &bytes).unwrap();

        let report = fix(
            DoctorContext {
                data_root: root.to_path_buf(),
                explicit_resources: None,
                options: DoctorOptions {
                    categories: Some(vec![Category::Runtime]),
                    language: Language::English,
                    ..Default::default()
                },
            },
            FixRequest {
                fix_ids: vec![],
                dry_run: true,
                allow_privileged: false,
            },
        )
        .await;

        assert!(report.dry_run);
        assert!(control.exists());
        assert_eq!(std::fs::read(&control).unwrap(), bytes);
        assert!(report.counts.planned >= 1);
        let item = report
            .items
            .iter()
            .find(|i| i.fix_id == "runtime.clean_stale_endpoint")
            .unwrap();
        assert_eq!(item.status, FixItemStatus::Planned);
    }

    #[tokio::test]
    async fn fix_cleans_stale_endpoint_and_post_report_passes() {
        let temporary = tempfile::tempdir().unwrap();
        let root = temporary.path();
        let control = root.join("control.json");
        std::fs::write(
            &control,
            serde_json::to_vec(&serde_json::json!({
                "protocol": crate::control::PROTOCOL,
                "port": 65531,
                "pid": 999_999,
                "owner": "daemon",
                "token": "0".repeat(64)
            }))
            .unwrap(),
        )
        .unwrap();

        let result = fix(
            DoctorContext {
                data_root: root.to_path_buf(),
                explicit_resources: None,
                options: DoctorOptions {
                    categories: Some(vec![Category::Runtime]),
                    language: Language::English,
                    ..Default::default()
                },
            },
            FixRequest::default(),
        )
        .await;

        assert!(!result.dry_run);
        assert!(!control.exists());
        assert!(result.counts.applied >= 1);
        let backend = result
            .report
            .checks
            .iter()
            .find(|c| c.id == "runtime.backend")
            .unwrap();
        assert_eq!(backend.status, Status::Pass);
    }

    #[tokio::test]
    async fn fix_switches_occupied_mixed_port_when_unlocked_and_blocks_under_claude_protection() {
        let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let occupied = listener.local_addr().unwrap().port();

        let temporary = tempfile::tempdir().unwrap();
        let root = temporary.path();
        let store = crate::config::Store::at(root.to_path_buf()).unwrap();
        let profile_id = uuid::Uuid::new_v4().to_string();
        let locked_settings = Settings {
            mixed_port: occupied,
            active_profile: Some(profile_id.clone()),
            claude_protection: Some(Arc::new(Protection::new(
                profile_id,
                "node".into(),
                Previous {
                    mode: "rule".into(),
                    proxy_mode: ProxyMode::Off,
                    selectors: Default::default(),
                },
            ))),
            ..Default::default()
        };
        store.save_settings(&locked_settings).unwrap();

        let blocked = fix(
            DoctorContext {
                data_root: root.to_path_buf(),
                explicit_resources: None,
                options: DoctorOptions {
                    categories: Some(vec![Category::Network]),
                    language: Language::English,
                    ..Default::default()
                },
            },
            FixRequest {
                fix_ids: vec!["network.switch_mixed_port".into()],
                dry_run: false,
                allow_privileged: false,
            },
        )
        .await;
        assert_eq!(blocked.counts.blocked, 1);
        assert_eq!(store.read_settings().unwrap().mixed_port, occupied);

        let unlocked_settings = Settings {
            mixed_port: occupied,
            ..Default::default()
        };
        store.save_settings(&unlocked_settings).unwrap();

        let applied = fix(
            DoctorContext {
                data_root: root.to_path_buf(),
                explicit_resources: None,
                options: DoctorOptions {
                    categories: Some(vec![Category::Network]),
                    language: Language::English,
                    ..Default::default()
                },
            },
            FixRequest {
                fix_ids: vec!["network.switch_mixed_port".into()],
                dry_run: false,
                allow_privileged: false,
            },
        )
        .await;
        drop(listener);

        assert_eq!(applied.counts.applied, 1);
        let new_port = store.read_settings().unwrap().mixed_port;
        assert_ne!(new_port, occupied);
        let mixed = applied
            .report
            .checks
            .iter()
            .find(|c| c.id == "network.mixed_port")
            .unwrap();
        assert_eq!(mixed.status, Status::Pass);
    }

    #[tokio::test]
    async fn fix_never_runs_privileged_tun_env_without_allow_privileged() {
        let temporary = tempfile::tempdir().unwrap();
        let report = fix(
            DoctorContext {
                data_root: temporary.path().to_path_buf(),
                explicit_resources: None,
                options: DoctorOptions {
                    categories: Some(vec![Category::Privilege]),
                    language: Language::English,
                    ..Default::default()
                },
            },
            FixRequest {
                fix_ids: vec!["privilege.tun_env".into()],
                dry_run: false,
                allow_privileged: false,
            },
        )
        .await;
        assert_eq!(report.counts.applied, 0);
        let item = report
            .items
            .iter()
            .find(|i| i.fix_id == "privilege.tun_env")
            .unwrap();
        assert!(matches!(
            item.status,
            FixItemStatus::Blocked | FixItemStatus::Skipped
        ));
    }
}
