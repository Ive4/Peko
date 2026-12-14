use super::runtime::CliServiceState;
use crate::platform;
use peko_client_core::{
    config::{Language, Settings},
    doctor::{ActionKind, Category, CheckResult, EvidenceEntry, FixTier, Remediation, Status},
};
use std::{path::Path, time::Instant};

pub(super) async fn check_tun_privilege(
    resources: Option<&Path>,
    settings: Option<&Settings>,
    language: Language,
) -> CheckResult {
    let started = Instant::now();
    let title = language.text(
        "TUN 权限与系统网络助手",
        "TUN privileges and system network helper",
    );
    let wants_tun =
        settings.is_some_and(|s| s.proxy_selection().tun || s.claude_protection.is_some());

    #[cfg(windows)]
    {
        let res = resources.map(Path::to_path_buf);
        let diag = tokio::task::spawn_blocking(move || {
            platform::windows_service::diagnose(res.as_deref())
        })
        .await
        .unwrap_or_default();
        let mut evidence = vec![
            EvidenceEntry::new(
                "service_installed",
                diag.service_state.is_some().to_string(),
            ),
            EvidenceEntry::new("installed_launcher", diag.installed_launcher.to_string()),
        ];
        if let Some(valid) = diag.resources_core_valid {
            evidence.push(EvidenceEntry::new(
                "resources_core_valid",
                valid.to_string(),
            ));
        }
        if let Some(matches) = diag.launcher_matches {
            evidence.push(EvidenceEntry::new("launcher_matches", matches.to_string()));
        }
        if let Some(matches) = diag.bundle_matches {
            evidence.push(EvidenceEntry::new("bundle_matches", matches.to_string()));
        }

        if diag.resources_core_valid == Some(false) {
            return CheckResult::issue(
                "privilege.tun_env",
                Category::Privilege,
                title,
                Status::Fail,
                language.text(
                    "安装包资源中的 meow.exe 或 wintun.dll 校验失败，无法为 Windows TUN 服务授权。",
                    "Bundled meow.exe or wintun.dll failed verification; Windows TUN service cannot be installed.",
                ),
                "windows_tun_resources_invalid",
                started.elapsed().as_millis() as u64,
            )
            .with_evidence(evidence);
        }

        if let Some(error) = diag.service_error {
            return CheckResult::issue(
                "privilege.tun_env",
                Category::Privilege,
                title,
                Status::Unknown,
                match language {
                    Language::SimplifiedChinese => {
                        format!("无法查询 Windows 网络助手服务状态：{error}")
                    }
                    _ => format!("Could not query Windows network service state: {error}"),
                },
                "windows_service_query_failed",
                started.elapsed().as_millis() as u64,
            )
            .with_evidence(evidence);
        }

        let needs_repair = diag.service_state.is_none()
            || !diag.installed_launcher
            || diag.installed_core_valid == Some(false)
            || diag.launcher_matches == Some(false)
            || diag.bundle_matches == Some(false);

        if needs_repair {
            let code = if diag.service_state.is_none() {
                "windows_service_not_installed"
            } else {
                "windows_service_mismatch"
            };
            return CheckResult::issue(
                "privilege.tun_env",
                Category::Privilege,
                title,
                if wants_tun { Status::Fail } else { Status::Warn },
                if diag.service_state.is_none() {
                    language.text(
                        "Windows TUN 网络助手服务尚未安装；开启 TUN 模式时将触发一次 UAC 安装授权。",
                        "Windows TUN network helper service is not installed yet; enabling TUN will request UAC setup.",
                    )
                } else {
                    language.text(
                        "已安装的 Windows 网络助手版本或内核资源与当前应用不一致，需要修复授权。",
                        "Installed Windows network helper or core bundle differs from the current app and needs repair.",
                    )
                },
                code,
                started.elapsed().as_millis() as u64,
            )
            .with_evidence(evidence)
            .with_remediation(Remediation {
                tier: FixTier::PrivilegedGuided,
                fix_id: Some("privilege.tun_env".into()),
                action: ActionKind::PrivilegedFix,
                action_target: None,
                summary: language
                    .text(
                        "通过管理员 UAC 授权安装或修复 Windows 网络助手服务。",
                        "Install or repair the Windows network helper service via UAC authorization.",
                    )
                    .to_owned(),
                steps: vec![],
                command: Some("peko-cli proxy tun".into()),
                blocked_reason: None,
            });
        }

        CheckResult::pass(
            "privilege.tun_env",
            Category::Privilege,
            title,
            language.text(
                "Windows 网络助手服务已安装且内核与驱动校验一致。",
                "Windows network helper service is installed and matches the bundled core and driver.",
            ),
            started.elapsed().as_millis() as u64,
        )
        .with_evidence(evidence)
    }

    #[cfg(target_os = "linux")]
    {
        let _ = resources;
        tokio::task::spawn_blocking(move || {
            if let Err(error) = platform::check_tun_environment() {
                return CheckResult::issue(
                    "privilege.tun_env",
                    Category::Privilege,
                    title,
                    if wants_tun { Status::Fail } else { Status::Warn },
                    match language {
                        Language::SimplifiedChinese => format!("Linux TUN 内核环境不可用：{error:#}"),
                        _ => format!("Linux TUN kernel environment is unavailable: {error:#}"),
                    },
                    "linux_tun_env_unavailable",
                    started.elapsed().as_millis() as u64,
                )
                .with_remediation(Remediation {
                    tier: FixTier::Manual,
                    fix_id: None,
                    action: ActionKind::CopyCommand,
                    action_target: None,
                    summary: language
                        .text(
                            "检查宿主 /dev/net/tun 设备权限，或容器/沙箱的 NoNewPrivs 与 CapBnd 限制。",
                            "Verify /dev/net/tun availability or container/sandbox NoNewPrivs and CapBnd limits.",
                        )
                        .to_owned(),
                    steps: vec![],
                    command: Some("ls -l /dev/net/tun".into()),
                    blocked_reason: None,
                });
            }

            let is_root = unsafe {
                // SAFETY: geteuid takes no pointers and always succeeds on Unix.
                libc::geteuid() == 0
            };
            if is_root {
                return CheckResult::pass(
                    "privilege.tun_env",
                    Category::Privilege,
                    title,
                    language.text(
                        "当前以 root 身份运行且 /dev/net/tun 可用。",
                        "Running as root with /dev/net/tun available.",
                    ),
                    started.elapsed().as_millis() as u64,
                );
            }

            if !platform::deb_installed() {
                return CheckResult::issue(
                    "privilege.tun_env",
                    Category::Privilege,
                    title,
                    if wants_tun { Status::Fail } else { Status::Warn },
                    language.text(
                        "未检测到 /opt/peko 的 DEB 固定安装，自动 TUN 授权仅支持官方安装包。",
                        "Official DEB installation at /opt/peko not found; automatic TUN authorization requires the installed package.",
                    ),
                    "linux_deb_not_installed",
                    started.elapsed().as_millis() as u64,
                );
            }

            match platform::installed_authorized_status() {
                Ok(true) => CheckResult::pass(
                    "privilege.tun_env",
                    Category::Privilege,
                    title,
                    language.text(
                        "固定 TUN 启动器网络权限与专用 DNS 助手已就绪。",
                        "Fixed TUN launcher network capabilities and DNS helper are authorized.",
                    ),
                    started.elapsed().as_millis() as u64,
                ),
                Ok(false) => {
                    let has_pkexec = platform::pkexec_available();
                    CheckResult::issue(
                        "privilege.tun_env",
                        Category::Privilege,
                        title,
                        if wants_tun { Status::Fail } else { Status::Warn },
                        if has_pkexec {
                            language.text(
                                "固定 TUN 启动器尚未授权网络权限。",
                                "The fixed TUN launcher does not yet have network capabilities granted.",
                            )
                        } else {
                            language.text(
                                "固定 TUN 启动器尚未授权，且系统中缺少 /usr/bin/pkexec。",
                                "The fixed TUN launcher is unauthorized and /usr/bin/pkexec is missing.",
                            )
                        },
                        "linux_tun_not_authorized",
                        started.elapsed().as_millis() as u64,
                    )
                    .with_evidence(vec![EvidenceEntry::new("pkexec", has_pkexec.to_string())])
                    .with_remediation(Remediation {
                        tier: if has_pkexec {
                            FixTier::PrivilegedGuided
                        } else {
                            FixTier::Manual
                        },
                        fix_id: has_pkexec.then(|| "privilege.tun_env".into()),
                        action: if has_pkexec {
                            ActionKind::PrivilegedFix
                        } else {
                            ActionKind::CopyCommand
                        },
                        action_target: None,
                        summary: language
                            .text(
                                "使用管理员身份为固定 TUN 启动器授予一次网络权限。",
                                "Grant network capabilities once to the fixed TUN launcher with administrator privileges.",
                            )
                            .to_owned(),
                        steps: vec![],
                        command: Some("sudo /opt/peko/peko --authorize-tun".into()),
                        blocked_reason: None,
                    })
                }
                Err(error) => CheckResult::issue(
                    "privilege.tun_env",
                    Category::Privilege,
                    title,
                    Status::Unknown,
                    match language {
                        Language::SimplifiedChinese => format!("无法核对固定 TUN 启动器授权状态：{error:#}"),
                        _ => format!("Could not verify fixed TUN launcher authorization: {error:#}"),
                    },
                    "linux_tun_auth_unconfirmed",
                    started.elapsed().as_millis() as u64,
                ),
            }
        })
        .await
        .unwrap_or_else(|error| {
            CheckResult::issue(
                "privilege.tun_env",
                Category::Privilege,
                title,
                Status::Unknown,
                format!("TUN 权限检查中止：{error}"),
                "tun_privilege_check_failed",
                started.elapsed().as_millis() as u64,
            )
        })
    }

    #[cfg(target_os = "macos")]
    {
        let _ = resources;
        tokio::task::spawn_blocking(move || {
            let log_exists = platform::network_helper_log().is_some_and(|p| p.is_file());
            match platform::macos::service::probe_status() {
                Ok((protocol, true)) if protocol == 11 => CheckResult::pass(
                    "privilege.tun_env",
                    Category::Privilege,
                    title,
                    language.text(
                        "macOS 网络助手运行中，协议与内核摘要与当前应用一致。",
                        "macOS network helper is running and matches the current app protocol and core digest.",
                    ),
                    started.elapsed().as_millis() as u64,
                )
                .with_evidence(vec![
                    EvidenceEntry::new("protocol", protocol.to_string()),
                    EvidenceEntry::new("helper_log_present", log_exists.to_string()),
                ]),
                Ok((protocol, core_matches)) => CheckResult::issue(
                    "privilege.tun_env",
                    Category::Privilege,
                    title,
                    if wants_tun { Status::Fail } else { Status::Warn },
                    language.text(
                        "macOS 网络助手协议版本或内核摘要与当前应用不一致，需要重新授权。",
                        "macOS network helper protocol or core digest differs from the current app and needs reauthorization.",
                    ),
                    "macos_helper_mismatch",
                    started.elapsed().as_millis() as u64,
                )
                .with_evidence(vec![
                    EvidenceEntry::new("protocol", protocol.to_string()),
                    EvidenceEntry::new("core_matches", core_matches.to_string()),
                ])
                .with_remediation(Remediation {
                    tier: FixTier::PrivilegedGuided,
                    fix_id: Some("privilege.tun_env".into()),
                    action: ActionKind::PrivilegedFix,
                    action_target: None,
                    summary: language
                        .text(
                            "通过管理员授权安装或更新 macOS 网络助手。",
                            "Install or update the macOS privileged network helper.",
                        )
                        .to_owned(),
                    steps: vec![],
                    command: Some("peko-cli proxy tun".into()),
                    blocked_reason: None,
                }),
                Err(error) => CheckResult::issue(
                    "privilege.tun_env",
                    Category::Privilege,
                    title,
                    if wants_tun { Status::Fail } else { Status::Warn },
                    match language {
                        Language::SimplifiedChinese => {
                            format!("macOS 网络助手当前未就绪：{error:#}")
                        }
                        _ => format!("macOS network helper is not ready: {error:#}"),
                    },
                    "macos_helper_unavailable",
                    started.elapsed().as_millis() as u64,
                )
                .with_evidence(vec![EvidenceEntry::new(
                    "helper_log_present",
                    log_exists.to_string(),
                )])
                .with_remediation(Remediation {
                    tier: FixTier::PrivilegedGuided,
                    fix_id: Some("privilege.tun_env".into()),
                    action: ActionKind::PrivilegedFix,
                    action_target: None,
                    summary: language
                        .text(
                            "通过管理员授权安装或重启 macOS 网络助手。",
                            "Authorize and install the macOS network helper.",
                        )
                        .to_owned(),
                    steps: vec![],
                    command: Some("peko-cli proxy tun".into()),
                    blocked_reason: None,
                }),
            }
        })
        .await
        .unwrap_or_else(|error| {
            CheckResult::issue(
                "privilege.tun_env",
                Category::Privilege,
                title,
                Status::Unknown,
                format!("macOS 助手检查中止：{error}"),
                "macos_helper_check_failed",
                started.elapsed().as_millis() as u64,
            )
        })
    }

    #[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
    {
        let _ = (resources, wants_tun);
        CheckResult::skipped(
            "privilege.tun_env",
            Category::Privilege,
            title,
            language.text(
                "当前平台不支持特权 TUN 检查。",
                "Privileged TUN check is unsupported on this platform.",
            ),
            Some("unsupported_platform"),
            started.elapsed().as_millis() as u64,
        )
    }
}

pub(super) async fn check_autostart(
    data_root: &Path,
    explicit_resources: Option<&Path>,
    cli_service: CliServiceState,
    language: Language,
) -> CheckResult {
    let started = Instant::now();
    let title = language.text("登录自启与冲突检查", "Login autostart and conflict check");
    let root = data_root.to_path_buf();
    let res = explicit_resources.map(Path::to_path_buf);

    let (desktop_enabled, desktop_mismatch) = tokio::task::spawn_blocking(move || {
        let enabled = platform::autostart_enabled().map_err(|e| format!("{e:#}"));
        #[cfg(windows)]
        let mismatch = platform::autostart_path_mismatch(&root, res.as_deref()).0;
        #[cfg(target_os = "linux")]
        let mismatch = {
            let _ = (&root, &res);
            let diag = platform::desktop_startup_diagnostics();
            diag["autostart"]["exists"] == true
                && diag["autostart"]["matches_current_launcher"] == false
        };
        #[cfg(target_os = "macos")]
        let mismatch = {
            let _ = (&root, &res);
            std::env::var_os("HOME").is_some_and(|home| {
                let plist = std::path::PathBuf::from(home)
                    .join("Library/LaunchAgents/org.peko.desktop.plist");
                plist.exists() && matches!(enabled, Ok(false))
            })
        };
        #[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
        let mismatch = {
            let _ = (&root, &res);
            false
        };
        (enabled, mismatch)
    })
    .await
    .unwrap_or_else(|error| (Err(format!("自启探测中止：{error}")), false));

    match desktop_enabled {
        Err(error) => CheckResult::issue(
            "integration.autostart",
            Category::Privilege,
            title,
            Status::Unknown,
            match language {
                Language::SimplifiedChinese => format!("无法读取桌面开机自启状态：{error}"),
                _ => format!("Could not read desktop autostart status: {error}"),
            },
            "autostart_unreadable",
            started.elapsed().as_millis() as u64,
        ),
        Ok(desktop) => {
            if desktop && cli_service.enabled == Some(true) {
                return CheckResult::issue(
                    "integration.autostart",
                    Category::Privilege,
                    title,
                    Status::Warn,
                    language.text(
                        "同时启用了桌面客户端自启与 CLI 后台自启；登录后两者会竞争同一个数据目录实例锁。",
                        "Both desktop autostart and CLI background service are enabled; they will contend for the same instance lock at login.",
                    ),
                    "autostart_dual_enabled",
                    started.elapsed().as_millis() as u64,
                )
                .with_evidence(vec![
                    EvidenceEntry::new("desktop_autostart", "true"),
                    EvidenceEntry::new("cli_service", "true"),
                ])
                .with_remediation(Remediation {
                    tier: FixTier::SafeAuto,
                    fix_id: Some("integration.resolve_autostart".into()),
                    action: ActionKind::OpenSettingsGeneral,
                    action_target: None,
                    summary: language
                        .text(
                            "保留桌面客户端自启或 CLI 服务之一即可。",
                            "Keep either desktop autostart or the CLI service enabled, not both.",
                        )
                        .to_owned(),
                    steps: vec![],
                    command: Some("peko-cli service remove --yes".into()),
                    blocked_reason: None,
                });
            }

            if desktop_mismatch || cli_service.mismatch {
                return CheckResult::issue(
                    "integration.autostart",
                    Category::Privilege,
                    title,
                    Status::Warn,
                    language.text(
                        "已配置的自启路径与当前程序位置不一致，登录后可能无法正常自启。",
                        "Configured autostart target differs from the current executable path.",
                    ),
                    "autostart_path_mismatch",
                    started.elapsed().as_millis() as u64,
                )
                .with_remediation(Remediation {
                    tier: FixTier::SafeAuto,
                    fix_id: Some("integration.sync_service".into()),
                    action: ActionKind::OpenSettingsGeneral,
                    action_target: None,
                    summary: language
                        .text(
                            "在「设置 → 常规」重新开关后台自启动，或重新安装 CLI 服务。",
                            "Toggle background autostart in Settings -> General, or reinstall the CLI service.",
                        )
                        .to_owned(),
                    steps: vec![],
                    command: Some("peko-cli autostart on".into()),
                    blocked_reason: None,
                });
            }

            CheckResult::pass(
                "integration.autostart",
                Category::Privilege,
                title,
                language.text(
                    "桌面与 CLI 登录自启无冲突或路径漂移。",
                    "Desktop and CLI login autostart have no conflicts or stale paths.",
                ),
                started.elapsed().as_millis() as u64,
            )
            .with_evidence(vec![
                EvidenceEntry::new("desktop_autostart", desktop.to_string()),
                EvidenceEntry::new(
                    "cli_service",
                    cli_service
                        .enabled
                        .map_or("unknown".into(), |v| v.to_string()),
                ),
            ])
        }
    }
}

pub(super) async fn check_desktop_tray(data_root: &Path, language: Language) -> CheckResult {
    let started = Instant::now();
    let title = language.text("桌面启动与托盘宿主", "Desktop startup and tray host");
    let startup_path = data_root.join("desktop-startup.json");

    let startup_record = tokio::task::spawn_blocking(move || {
        peko_client_core::doctor::rules::check_regular_file(&startup_path)
    })
    .await
    .ok()
    .and_then(|res| res.ok());

    if let Some(record) = &startup_record
        && record["tray_state"] == "failed"
    {
        let detail = record["tray_error"].as_str().unwrap_or("unknown");
        return CheckResult::issue(
            "integration.desktop_tray",
            Category::Privilege,
            title,
            Status::Warn,
            match language {
                Language::SimplifiedChinese => {
                    format!("最近一次桌面启动时系统托盘初始化失败：{detail}")
                }
                _ => format!("System tray initialization failed on last desktop launch: {detail}"),
            },
            "tray_init_failed",
            started.elapsed().as_millis() as u64,
        )
        .with_evidence(vec![EvidenceEntry::new("tray_state", "failed")]);
    }

    #[cfg(target_os = "linux")]
    {
        let graphical = std::env::var_os("DISPLAY").is_some_and(|v| !v.is_empty())
            || std::env::var_os("WAYLAND_DISPLAY").is_some_and(|v| !v.is_empty());
        if !graphical {
            return CheckResult::skipped(
                "integration.desktop_tray",
                Category::Privilege,
                title,
                language.text(
                    "当前无图形显示会话（SSH / 无头终端），跳过系统托盘检查。",
                    "No graphical display session (SSH / headless terminal); tray check skipped.",
                ),
                Some("headless_session"),
                started.elapsed().as_millis() as u64,
            );
        }
        let diag = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            tokio::task::spawn_blocking(platform::desktop_startup_diagnostics),
        )
        .await;
        if let Ok(Ok(value)) = diag {
            let host_state = value["tray_bus"]["host"]["state"].as_str();
            let registered = value["tray_bus"]["host"]["registered"].as_bool();
            if value["tray_bus"]["state"] == "unavailable" || registered == Some(false) {
                return CheckResult::issue(
                    "integration.desktop_tray",
                    Category::Privilege,
                    title,
                    Status::Warn,
                    language.text(
                        "当前 Linux 桌面会话未检测到已注册的 StatusNotifierWatcher 托盘宿主。",
                        "No registered StatusNotifierWatcher tray host detected in this Linux desktop session.",
                    ),
                    "tray_host_missing",
                    started.elapsed().as_millis() as u64,
                )
                .with_evidence(vec![EvidenceEntry::new(
                    "tray_host_state",
                    host_state.unwrap_or("unavailable"),
                )]);
            }
        }
    }

    CheckResult::pass(
        "integration.desktop_tray",
        Category::Privilege,
        title,
        language.text(
            "桌面启动记录与托盘宿主未见异常。",
            "Desktop startup record and tray host look healthy.",
        ),
        started.elapsed().as_millis() as u64,
    )
}
