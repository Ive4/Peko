use crate::control::{self, Command, Endpoint, Meta, Owner, Remote};
use peko_client_core::{
    api::Api,
    config::{Language, Store},
    doctor::{ActionKind, Category, CheckResult, EvidenceEntry, FixTier, Remediation, Status},
};
use std::{
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

pub(super) struct BackendProbe {
    pub(super) endpoint: Result<Option<Endpoint>, String>,
    pub(super) owner_locked: Result<bool, String>,
    pub(super) remote: Option<Remote>,
    pub(super) meta: Option<Meta>,
    pub(super) meta_error: Option<String>,
    pub(super) elapsed_ms: u64,
}

impl BackendProbe {
    pub(super) fn core_running(&self) -> Option<bool> {
        if let Some(meta) = &self.meta {
            Some(meta.running)
        } else if self.owner_locked.as_ref().ok() == Some(&false) {
            Some(false)
        } else {
            None
        }
    }
}

pub(super) async fn probe_backend(data_root: &Path) -> BackendProbe {
    let started = Instant::now();
    let root = data_root.to_path_buf();
    let (endpoint, owner_locked) = tokio::task::spawn_blocking(move || {
        let store = Store { root };
        let endpoint = Endpoint::read(&store).map_err(|error| format!("{error:#}"));
        let locked = control::owner_locked(&store).map_err(|error| format!("{error:#}"));
        (endpoint, locked)
    })
    .await
    .unwrap_or_else(|error| {
        (
            Err(format!("端点读取任务中止：{error}")),
            Err(format!("占用锁探测中止：{error}")),
        )
    });

    let mut remote = None;
    let mut meta = None;
    let mut meta_error = None;
    if let Ok(Some(ep)) = &endpoint {
        let client = Remote::new(ep.clone(), Duration::from_secs(3));
        match tokio::time::timeout(
            Duration::from_secs(3),
            client.request::<Meta>(Command::Meta),
        )
        .await
        {
            Ok(Ok(received)) => {
                remote = Some(client);
                meta = Some(received);
            }
            Ok(Err(error)) => {
                meta_error = Some(format!("{error:#}"));
            }
            Err(_) => {
                meta_error = Some("查询后台 Meta 超过 3 秒".into());
            }
        }
    }

    BackendProbe {
        endpoint,
        owner_locked,
        remote,
        meta,
        meta_error,
        elapsed_ms: started.elapsed().as_millis() as u64,
    }
}

pub(super) fn check_backend(probe: &BackendProbe, language: Language) -> CheckResult {
    let title = language.text("后台进程与控制端点", "Backend process and control endpoint");
    if let Some(meta) = &probe.meta {
        let ep = probe.endpoint.as_ref().ok().and_then(|opt| opt.as_ref());
        let owner = match meta.owner {
            Owner::Gui => "gui",
            Owner::Daemon => "daemon",
        };
        let mut evidence = vec![
            EvidenceEntry::new("owner", owner),
            EvidenceEntry::new("version", &meta.version),
            EvidenceEntry::new("running", meta.running.to_string()),
        ];
        if let Some(ep) = ep {
            evidence.push(EvidenceEntry::new("pid", ep.pid.to_string()));
            evidence.push(EvidenceEntry::new("control_port", ep.port.to_string()));
        }
        return CheckResult::pass(
            "runtime.backend",
            Category::Runtime,
            title,
            match language {
                Language::SimplifiedChinese => format!("后台进程存活并可正常通信（{owner}）。"),
                _ => format!("Backend process is alive and reachable ({owner})."),
            },
            probe.elapsed_ms,
        )
        .with_evidence(evidence);
    }

    if let Err(error) = &probe.endpoint {
        return CheckResult::issue(
            "runtime.backend",
            Category::Runtime,
            title,
            Status::Fail,
            match language {
                Language::SimplifiedChinese => format!("本机控制端点文件无效或不可读：{error}"),
                _ => format!("Local control endpoint file is invalid or unreadable: {error}"),
            },
            "control_endpoint_invalid",
            probe.elapsed_ms,
        )
        .with_remediation(Remediation {
            tier: FixTier::Manual,
            fix_id: None,
            action: ActionKind::CopyCommand,
            action_target: None,
            summary: language
                .text(
                    "退出旧版本客户端或检查 control.json 文件权限后重试。",
                    "Quit any older client process or verify control.json permissions.",
                )
                .to_owned(),
            steps: vec![],
            command: Some("peko-cli status".into()),
            blocked_reason: None,
        });
    }

    if let Ok(Some(ep)) = &probe.endpoint
        && probe.owner_locked.as_ref().ok() == Some(&false)
    {
        return CheckResult::issue(
            "runtime.backend",
            Category::Runtime,
            title,
            Status::Warn,
            language.text(
                "检测到残留的 control.json 控制端点，但后台实例锁未占用，可能为上次异常退出残留。",
                "Found a stale control.json endpoint whose backend lock is not held (likely left by an unclean exit).",
            ),
            "stale_control_endpoint",
            probe.elapsed_ms,
        )
        .with_evidence(vec![
            EvidenceEntry::new("stale_pid", ep.pid.to_string()),
            EvidenceEntry::new("stale_port", ep.port.to_string()),
        ])
        .with_remediation(Remediation {
            tier: FixTier::SafeAuto,
            fix_id: Some("runtime.clean_stale_endpoint".into()),
            action: ActionKind::Fix,
            action_target: None,
            summary: language
                .text(
                    "安全清理失效的 control.json 残留文件。",
                    "Safely clean up the stale control.json endpoint file.",
                )
                .to_owned(),
            steps: vec![],
            command: Some("peko-cli start".into()),
            blocked_reason: None,
        });
    }

    if probe.owner_locked.as_ref().ok() == Some(&true) {
        let mut evidence = Vec::new();
        if let Some(error) = &probe.meta_error {
            evidence.push(EvidenceEntry::new("error", error));
        }
        return CheckResult::issue(
            "runtime.backend",
            Category::Runtime,
            title,
            Status::Fail,
            language.text(
                "后台进程持有实例锁，但控制接口无响应或拒绝通信。",
                "A backend process holds the instance lock, but the control endpoint is unreachable.",
            ),
            "backend_unreachable",
            probe.elapsed_ms,
        )
        .with_evidence(evidence)
        .with_remediation(Remediation {
            tier: FixTier::Manual,
            fix_id: None,
            action: ActionKind::CopyCommand,
            action_target: None,
            summary: language
                .text(
                    "请先运行离线诊断保留现场日志，再检查后台进程或重启客户端。",
                    "Save offline diagnostics first, then inspect or restart the hung backend process.",
                )
                .to_owned(),
            steps: vec![],
            command: Some("peko-cli diagnose --offline --output peko-diagnose.json".into()),
            blocked_reason: None,
        });
    }

    CheckResult::pass(
        "runtime.backend",
        Category::Runtime,
        title,
        language.text(
            "后台当前未运行（无异常残留）。",
            "Backend is currently stopped (clean state).",
        ),
        probe.elapsed_ms,
    )
}

pub(super) async fn check_core(probe: &BackendProbe, language: Language) -> CheckResult {
    let started = Instant::now();
    let title = language.text("内核运行与控制接口", "Core runtime and controller API");
    let Some(meta) = &probe.meta else {
        if probe.owner_locked.as_ref().ok() == Some(&true) {
            return CheckResult::issue(
                "runtime.core",
                Category::Runtime,
                title,
                Status::Unknown,
                language.text(
                    "由于后台不可达，无法确认内核运行状态。",
                    "Could not verify core runtime state because the backend is unreachable.",
                ),
                "core_status_unknown",
                started.elapsed().as_millis() as u64,
            );
        }
        return CheckResult::pass(
            "runtime.core",
            Category::Runtime,
            title,
            language.text(
                "后台与内核当前均未运行。",
                "Both backend and core are stopped.",
            ),
            started.elapsed().as_millis() as u64,
        );
    };

    if !meta.running {
        let mut remediation = Remediation {
            tier: FixTier::SafeAuto,
            fix_id: Some("runtime.restart_core".into()),
            action: ActionKind::Fix,
            action_target: None,
            summary: language
                .text(
                    "后台运行中但内核未启动，可尝试重新启动内核。",
                    "The backend is running while the core is stopped; try starting the core.",
                )
                .to_owned(),
            steps: vec![],
            command: Some("peko-cli start".into()),
            blocked_reason: None,
        };
        if meta.settings.claude_protection.is_some() {
            remediation.blocked_reason = Some(
                language
                    .text(
                        "Claude 保护已启用；可使用允许的启动恢复入口。",
                        "Claude protection is active.",
                    )
                    .to_owned(),
            );
        }
        return CheckResult::issue(
            "runtime.core",
            Category::Runtime,
            title,
            Status::Warn,
            language.text(
                "后台进程正在运行，但 Meow 内核当前处于停止状态。",
                "Backend is alive, but the Meow core is currently stopped.",
            ),
            "core_stopped",
            started.elapsed().as_millis() as u64,
        )
        .with_remediation(remediation);
    }

    let api = match Api::new(&meta.settings) {
        Ok(api) => api,
        Err(error) => {
            return CheckResult::issue(
                "runtime.core",
                Category::Runtime,
                title,
                Status::Fail,
                match language {
                    Language::SimplifiedChinese => format!("无法初始化内核控制器客户端：{error:#}"),
                    _ => format!("Failed to construct core controller API client: {error:#}"),
                },
                "controller_api_failed",
                started.elapsed().as_millis() as u64,
            );
        }
    };

    match tokio::time::timeout(Duration::from_secs(3), api.version_capabilities()).await {
        Ok(Ok(version)) => {
            let mut evidence = vec![
                EvidenceEntry::new("core_version", &version.version),
                EvidenceEntry::new("controller_port", meta.settings.controller_port.to_string()),
                EvidenceEntry::new("proxy_mode", format!("{:?}", meta.settings.proxy_selection())),
            ];
            if !meta.controller_timeouts.is_empty() {
                evidence.push(EvidenceEntry::new(
                    "controller_timeouts",
                    meta.controller_timeouts.len().to_string(),
                ));
                if let Some(last) = meta.controller_timeouts.last() {
                    evidence.push(EvidenceEntry::new("last_timeout_kind", &last.kind));
                }
                return CheckResult::issue(
                    "runtime.core",
                    Category::Runtime,
                    title,
                    Status::Warn,
                    match language {
                        Language::SimplifiedChinese => format!(
                            "内核控制接口当前可达，但本进程累计记录了 {} 次控制器超时。",
                            meta.controller_timeouts.len()
                        ),
                        _ => format!(
                            "Core controller API is reachable, but {} controller timeouts were recorded in this session.",
                            meta.controller_timeouts.len()
                        ),
                    },
                    "controller_timeouts_recorded",
                    started.elapsed().as_millis() as u64,
                )
                .with_evidence(evidence);
            }
            CheckResult::pass(
                "runtime.core",
                Category::Runtime,
                title,
                language.text(
                    "Meow 内核运行中，控制接口 (/version) 响应正常。",
                    "Meow core is running and controller API (/version) responded normally.",
                ),
                started.elapsed().as_millis() as u64,
            )
            .with_evidence(evidence)
        }
        Ok(Err(error)) => CheckResult::issue(
            "runtime.core",
            Category::Runtime,
            title,
            Status::Fail,
            match language {
                Language::SimplifiedChinese => format!("内核控制接口访问失败：{error:#}"),
                _ => format!("Core controller API request failed: {error:#}"),
            },
            "controller_api_failed",
            started.elapsed().as_millis() as u64,
        )
        .with_remediation(Remediation {
            tier: FixTier::SafeAuto,
            fix_id: Some("runtime.restart_core".into()),
            action: ActionKind::Fix,
            action_target: None,
            summary: language
                .text(
                    "尝试重启内核以重建控制接口监听与密钥同步。",
                    "Try restarting the core to re-establish controller listening and secret synchronization.",
                )
                .to_owned(),
            steps: vec![],
            command: Some("peko-cli restart".into()),
            blocked_reason: None,
        }),
        Err(_) => CheckResult::issue(
            "runtime.core",
            Category::Runtime,
            title,
            Status::Fail,
            language.text(
                "请求 Meow 内核 /version 超过 3 秒无响应。",
                "Request to Meow core /version timed out after 3 seconds.",
            ),
            "controller_api_timeout",
            started.elapsed().as_millis() as u64,
        )
        .with_remediation(Remediation {
            tier: FixTier::SafeAuto,
            fix_id: Some("runtime.restart_core".into()),
            action: ActionKind::Fix,
            action_target: None,
            summary: language
                .text(
                    "查看日志或重启内核以恢复控制接口响应。",
                    "Inspect logs or restart the core to recover controller responsiveness.",
                )
                .to_owned(),
            steps: vec![],
            command: Some("peko-cli restart".into()),
            blocked_reason: None,
        }),
    }
}

#[cfg_attr(windows, allow(dead_code))]
pub(super) fn cli_executable() -> Option<PathBuf> {
    let exe = std::env::current_exe().ok()?;
    let name = exe.file_stem()?.to_str()?;
    if name == "peko-cli" {
        return Some(exe);
    }
    let sibling = exe.with_file_name(if cfg!(windows) {
        "peko-cli.exe"
    } else {
        "peko-cli"
    });
    sibling.is_file().then_some(sibling)
}

#[derive(Debug, Default)]
pub(super) struct CliServiceState {
    pub(super) enabled: Option<bool>,
    pub(super) mismatch: bool,
}

pub(super) async fn inspect_cli_service(
    data_root: &Path,
    explicit_resources: Option<&Path>,
    probe: &BackendProbe,
    language: Language,
) -> (CheckResult, CliServiceState) {
    let started = Instant::now();
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    let title = language.text("CLI 后台登录服务", "CLI background login service");

    #[cfg(windows)]
    {
        let root = data_root.to_path_buf();
        let res = explicit_resources.map(Path::to_path_buf);
        let result = tokio::task::spawn_blocking(move || {
            let enabled = crate::platform::headless_startup(&root, res.as_deref(), None);
            let (_, mismatch) = crate::platform::autostart_path_mismatch(&root, res.as_deref());
            (enabled, mismatch)
        })
        .await;
        let _ = probe;
        match result {
            Ok((Ok(enabled), mismatch)) => {
                if mismatch {
                    let check = CheckResult::issue(
                        "runtime.service",
                        Category::Runtime,
                        title,
                        Status::Warn,
                        language.text(
                            "Windows CLI 登录自启记录的可执行路径与当前程序位置不一致。",
                            "Windows CLI logon startup task points to a different executable path.",
                        ),
                        "service_path_mismatch",
                        started.elapsed().as_millis() as u64,
                    )
                    .with_remediation(Remediation {
                        tier: FixTier::SafeAuto,
                        fix_id: Some("integration.sync_service".into()),
                        action: ActionKind::Fix,
                        action_target: None,
                        summary: language
                            .text(
                                "重新同步或重装当前位置的 CLI 登录自启配置。",
                                "Re-sync or reinstall CLI logon startup for the current executable path.",
                            )
                            .to_owned(),
                        steps: vec![],
                        command: Some("peko-cli service install --yes".into()),
                        blocked_reason: None,
                    });
                    return (
                        check,
                        CliServiceState {
                            enabled: Some(enabled),
                            mismatch: true,
                        },
                    );
                }
                let check = CheckResult::pass(
                    "runtime.service",
                    Category::Runtime,
                    title,
                    if enabled {
                        language.text(
                            "CLI 登录自启任务已配置且路径一致。",
                            "CLI logon task is configured and matches current executable.",
                        )
                    } else {
                        language.text(
                            "未配置 CLI 登录自启任务。",
                            "CLI logon startup task is not configured.",
                        )
                    },
                    started.elapsed().as_millis() as u64,
                )
                .with_evidence(vec![EvidenceEntry::new("enabled", enabled.to_string())]);
                (
                    check,
                    CliServiceState {
                        enabled: Some(enabled),
                        mismatch: false,
                    },
                )
            }
            Ok((Err(error), _)) => (
                CheckResult::issue(
                    "runtime.service",
                    Category::Runtime,
                    title,
                    Status::Unknown,
                    match language {
                        Language::SimplifiedChinese => {
                            format!("无法读取 CLI 登录自启状态：{error:#}")
                        }
                        _ => format!("Could not read CLI logon startup state: {error:#}"),
                    },
                    "service_query_failed",
                    started.elapsed().as_millis() as u64,
                ),
                CliServiceState::default(),
            ),
            Err(error) => (
                CheckResult::issue(
                    "runtime.service",
                    Category::Runtime,
                    title,
                    Status::Unknown,
                    format!("CLI 服务状态探测中止：{error}"),
                    "service_query_failed",
                    started.elapsed().as_millis() as u64,
                ),
                CliServiceState::default(),
            ),
        }
    }

    #[cfg(target_os = "linux")]
    {
        inspect_linux_service(data_root, explicit_resources, probe, language, started).await
    }

    #[cfg(target_os = "macos")]
    {
        inspect_macos_service(data_root, explicit_resources, probe, language, started).await
    }

    #[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
    {
        let _ = (data_root, explicit_resources, probe);
        (
            CheckResult::skipped(
                "runtime.service",
                Category::Runtime,
                title,
                language.text(
                    "当前平台不支持 CLI 登录服务检查。",
                    "CLI login service check is unsupported on this platform.",
                ),
                Some("unsupported_platform"),
                started.elapsed().as_millis() as u64,
            ),
            CliServiceState::default(),
        )
    }
}

#[cfg(target_os = "linux")]
async fn inspect_linux_service(
    data_root: &Path,
    explicit_resources: Option<&Path>,
    probe: &BackendProbe,
    language: Language,
    started: Instant,
) -> (CheckResult, CliServiceState) {
    let title = language.text("CLI 后台登录服务", "CLI background login service");
    let Ok(unit_path) = crate::platform::cli_service::path() else {
        return (
            CheckResult::issue(
                "runtime.service",
                Category::Runtime,
                title,
                Status::Unknown,
                language.text(
                    "无法确定 systemd 用户服务配置路径。",
                    "Could not determine systemd user unit path.",
                ),
                "service_path_unknown",
                started.elapsed().as_millis() as u64,
            ),
            CliServiceState::default(),
        );
    };

    let text = match std::fs::read_to_string(&unit_path) {
        Ok(text) => text,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return (
                CheckResult::pass(
                    "runtime.service",
                    Category::Runtime,
                    title,
                    language.text(
                        "未安装 CLI systemd 用户服务。",
                        "CLI systemd user service is not installed.",
                    ),
                    started.elapsed().as_millis() as u64,
                ),
                CliServiceState {
                    enabled: Some(false),
                    mismatch: false,
                },
            );
        }
        Err(error) => {
            return (
                CheckResult::issue(
                    "runtime.service",
                    Category::Runtime,
                    title,
                    Status::Unknown,
                    match language {
                        Language::SimplifiedChinese => {
                            format!("无法读取 systemd 用户服务文件：{error}")
                        }
                        _ => format!("Could not read systemd user unit: {error}"),
                    },
                    "service_config_unreadable",
                    started.elapsed().as_millis() as u64,
                ),
                CliServiceState::default(),
            );
        }
    };

    let mismatch = cli_executable()
        .and_then(|exe| {
            crate::platform::cli_service::definition(&exe, data_root, explicit_resources).ok()
        })
        .is_some_and(|expected| expected != text);

    let output = tokio::time::timeout(
        Duration::from_secs(3),
        tokio::process::Command::new("systemctl")
            .args([
                "--user",
                "--no-pager",
                "--no-ask-password",
                "show",
                crate::platform::cli_service::NAME,
                "--property=LoadState,UnitFileState,ActiveState,MainPID",
            ])
            .stdin(std::process::Stdio::null())
            .kill_on_drop(true)
            .output(),
    )
    .await;

    let (enabled, active, main_pid, query_error) = match output {
        Ok(Ok(out)) if out.status.success() => {
            let stdout = String::from_utf8_lossy(&out.stdout);
            let field = |name: &str| -> Option<String> {
                stdout
                    .lines()
                    .filter_map(|line| line.split_once('='))
                    .find_map(|(k, v)| (k == name).then(|| v.to_owned()))
            };
            let enabled = match field("UnitFileState").as_deref() {
                Some("enabled" | "enabled-runtime") => Some(true),
                Some("disabled" | "masked" | "masked-runtime") => Some(false),
                _ => None,
            };
            let active = match field("ActiveState").as_deref() {
                Some("active" | "reloading") => Some(true),
                Some("inactive" | "failed") => Some(false),
                _ => None,
            };
            let pid = field("MainPID").and_then(|v| v.parse::<u32>().ok());
            (enabled, active, pid, None)
        }
        Ok(Ok(out)) => (
            None,
            None,
            None,
            Some(String::from_utf8_lossy(&out.stderr).trim().to_owned()),
        ),
        Ok(Err(error)) => (None, None, None, Some(error.to_string())),
        Err(_) => (None, None, None, Some("systemctl query timed out".into())),
    };

    if mismatch {
        return (
            CheckResult::issue(
                "runtime.service",
                Category::Runtime,
                title,
                Status::Warn,
                language.text(
                    "已安装的 systemd 用户服务内容与当前程序路径或数据目录不一致。",
                    "Installed systemd user unit differs from the current executable or data directory.",
                ),
                "service_path_mismatch",
                started.elapsed().as_millis() as u64,
            )
            .with_remediation(Remediation {
                tier: FixTier::SafeAuto,
                fix_id: Some("integration.sync_service".into()),
                action: ActionKind::Fix,
                action_target: None,
                summary: language
                    .text(
                        "使用当前程序和数据目录重新安装 CLI 登录服务。",
                        "Reinstall the CLI login service for the current executable and data directory.",
                    )
                    .to_owned(),
                steps: vec![],
                command: Some("peko-cli service remove --yes && peko-cli service install --yes".into()),
                blocked_reason: None,
            }),
            CliServiceState {
                enabled,
                mismatch: true,
            },
        );
    }

    if let Some(err) = query_error {
        return (
            CheckResult::issue(
                "runtime.service",
                Category::Runtime,
                title,
                Status::Unknown,
                match language {
                    Language::SimplifiedChinese => {
                        format!("已安装服务文件，但无法查询 systemd 用户状态：{err}")
                    }
                    _ => format!(
                        "Unit file is installed, but systemd user status is unavailable: {err}"
                    ),
                },
                "service_query_unavailable",
                started.elapsed().as_millis() as u64,
            ),
            CliServiceState {
                enabled,
                mismatch: false,
            },
        );
    }

    let owner_ep = probe.endpoint.as_ref().ok().and_then(|ep| ep.as_ref());
    if enabled == Some(true)
        && let Some(ep) = owner_ep
        && ep.owner == Owner::Daemon
        && (active != Some(true) || main_pid != Some(ep.pid))
    {
        return (
            CheckResult::issue(
                "runtime.service",
                Category::Runtime,
                title,
                Status::Warn,
                language.text(
                    "CLI 后台当前独立运行于 systemd 用户服务之外（detached）。",
                    "CLI backend is currently running outside the systemd user service (detached).",
                ),
                "service_ownership_detached",
                started.elapsed().as_millis() as u64,
            )
            .with_evidence(vec![
                EvidenceEntry::new("owner_pid", ep.pid.to_string()),
                EvidenceEntry::new("service_main_pid", main_pid.unwrap_or(0).to_string()),
            ]),
            CliServiceState {
                enabled,
                mismatch: false,
            },
        );
    }

    (
        CheckResult::pass(
            "runtime.service",
            Category::Runtime,
            title,
            language.text(
                "CLI systemd 用户服务配置与状态正常。",
                "CLI systemd user service configuration and status are healthy.",
            ),
            started.elapsed().as_millis() as u64,
        )
        .with_evidence(vec![
            EvidenceEntry::new(
                "enabled",
                enabled.map_or("unknown".into(), |v| v.to_string()),
            ),
            EvidenceEntry::new("active", active.map_or("unknown".into(), |v| v.to_string())),
        ]),
        CliServiceState {
            enabled,
            mismatch: false,
        },
    )
}

#[cfg(target_os = "macos")]
async fn inspect_macos_service(
    data_root: &Path,
    explicit_resources: Option<&Path>,
    _probe: &BackendProbe,
    language: Language,
    started: Instant,
) -> (CheckResult, CliServiceState) {
    let title = language.text("CLI 后台登录服务", "CLI background login service");
    let Some(home) = std::env::var_os("HOME") else {
        return (
            CheckResult::issue(
                "runtime.service",
                Category::Runtime,
                title,
                Status::Unknown,
                language.text(
                    "无法确定用户主目录。",
                    "Could not determine HOME directory.",
                ),
                "service_path_unknown",
                started.elapsed().as_millis() as u64,
            ),
            CliServiceState::default(),
        );
    };
    let plist_path = PathBuf::from(home).join("Library/LaunchAgents/org.peko.cli.plist");
    let text = match std::fs::read_to_string(&plist_path) {
        Ok(text) => text,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return (
                CheckResult::pass(
                    "runtime.service",
                    Category::Runtime,
                    title,
                    language.text(
                        "未安装 CLI LaunchAgent 服务。",
                        "CLI LaunchAgent is not installed.",
                    ),
                    started.elapsed().as_millis() as u64,
                ),
                CliServiceState {
                    enabled: Some(false),
                    mismatch: false,
                },
            );
        }
        Err(error) => {
            return (
                CheckResult::issue(
                    "runtime.service",
                    Category::Runtime,
                    title,
                    Status::Unknown,
                    match language {
                        Language::SimplifiedChinese => format!("无法读取 CLI LaunchAgent：{error}"),
                        _ => format!("Could not read CLI LaunchAgent: {error}"),
                    },
                    "service_config_unreadable",
                    started.elapsed().as_millis() as u64,
                ),
                CliServiceState::default(),
            );
        }
    };

    let data_str = data_root.to_string_lossy();
    let exe_matches = cli_executable()
        .and_then(|p| p.canonicalize().ok())
        .is_some_and(|p| text.contains(p.to_string_lossy().as_ref()));
    let data_matches = text.contains(data_str.as_ref());
    let resources_matches = explicit_resources
        .map(|p| text.contains(p.to_string_lossy().as_ref()))
        .unwrap_or(true);
    let mismatch = !(exe_matches && data_matches && resources_matches);

    let uid = unsafe {
        // SAFETY: geteuid takes no pointers and always succeeds on Unix.
        libc::geteuid()
    };
    let target = format!("gui/{uid}/org.peko.cli");
    let query = tokio::time::timeout(
        Duration::from_secs(3),
        tokio::process::Command::new("launchctl")
            .args(["print", &target])
            .stdin(std::process::Stdio::null())
            .kill_on_drop(true)
            .output(),
    )
    .await;

    if mismatch {
        return (
            CheckResult::issue(
                "runtime.service",
                Category::Runtime,
                title,
                Status::Warn,
                language.text(
                    "已安装的 CLI LaunchAgent 路径或数据目录与当前环境不一致。",
                    "Installed CLI LaunchAgent differs from current executable or data directory.",
                ),
                "service_path_mismatch",
                started.elapsed().as_millis() as u64,
            )
            .with_remediation(Remediation {
                tier: FixTier::SafeAuto,
                fix_id: Some("integration.sync_service".into()),
                action: ActionKind::Fix,
                action_target: None,
                summary: language
                    .text(
                        "重新安装当前路径的 CLI LaunchAgent 服务。",
                        "Reinstall the CLI LaunchAgent for the current path.",
                    )
                    .to_owned(),
                steps: vec![],
                command: Some(
                    "peko-cli service remove --yes && peko-cli service install --yes".into(),
                ),
                blocked_reason: None,
            }),
            CliServiceState {
                enabled: Some(true),
                mismatch: true,
            },
        );
    }

    match query {
        Ok(Ok(out)) if out.status.success() => (
            CheckResult::pass(
                "runtime.service",
                Category::Runtime,
                title,
                language.text(
                    "CLI LaunchAgent 已安装并已加载。",
                    "CLI LaunchAgent is installed and loaded.",
                ),
                started.elapsed().as_millis() as u64,
            ),
            CliServiceState {
                enabled: Some(true),
                mismatch: false,
            },
        ),
        _ => (
            CheckResult::issue(
                "runtime.service",
                Category::Runtime,
                title,
                Status::Unknown,
                language.text(
                    "已安装 CLI LaunchAgent，但 launchctl 未确认加载状态。",
                    "CLI LaunchAgent plist exists, but launchctl status could not be confirmed.",
                ),
                "service_query_unavailable",
                started.elapsed().as_millis() as u64,
            ),
            CliServiceState {
                enabled: Some(true),
                mismatch: false,
            },
        ),
    }
}
