use super::model::{ActionKind, FixTier, Remediation};
use crate::config::Language;
use serde::Deserialize;

#[derive(Debug, Deserialize)]
pub(super) struct InstallerFailure {
    #[serde(default)]
    pub(super) schema: u32,
    #[serde(default)]
    pub(super) stage: String,
    #[serde(default)]
    pub(super) file: String,
    #[serde(default)]
    pub(super) win32_error: u32,
    #[serde(default)]
    pub(super) exit_code: u32,
}

#[derive(Debug, Deserialize)]
pub(super) struct UpdateInstallRecord {
    #[serde(default)]
    pub(super) version: String,
    #[serde(default)]
    pub(super) state: String,
    #[serde(default)]
    pub(super) message: String,
    #[serde(default)]
    pub(super) error: bool,
    #[serde(default)]
    pub(super) acknowledged: bool,
    #[serde(default)]
    pub(super) installer_failure: Option<InstallerFailure>,
}

pub(super) fn update_failure_summary(
    record: &UpdateInstallRecord,
    language: Language,
) -> (String, Remediation) {
    if let Some(failure) = record
        .installer_failure
        .as_ref()
        .filter(|failure| failure.schema == 1)
    {
        let file = failure.file.strip_prefix("./").unwrap_or(&failure.file);
        let stage = match failure.stage.as_str() {
            "preflight" => language.text("写入预检", "write preflight"),
            "extract" => language.text("解包写入", "package extraction"),
            "uninstaller" => language.text("卸载器写入", "uninstaller creation"),
            other => other,
        };
        let (summary, steps) = match failure.win32_error {
            32 | 33 => (
                match language {
                    Language::SimplifiedChinese => format!(
                        "更新在{stage}阶段失败：文件 {file} 被其他进程占用（Win32 {}）",
                        failure.win32_error
                    ),
                    _ => format!(
                        "Update failed during {stage}: file {file} is locked by another process (Win32 {})",
                        failure.win32_error
                    ),
                },
                vec![
                    language
                        .text(
                            "退出所有正在运行的 Peko / peko-cli 后台进程或打开的文件句柄。",
                            "Close all running Peko / peko-cli background processes or open file handles.",
                        )
                        .to_owned(),
                    language
                        .text(
                            "确认无占用后重新执行更新安装。",
                            "Retry installing the update once locks are cleared.",
                        )
                        .to_owned(),
                ],
            ),
            5 | 19 => (
                match language {
                    Language::SimplifiedChinese => format!(
                        "更新在{stage}阶段被拒绝访问或只读保护：{file}（Win32 {}）",
                        failure.win32_error
                    ),
                    _ => format!(
                        "Update access denied or read-only protection during {stage} for {file} (Win32 {})",
                        failure.win32_error
                    ),
                },
                vec![
                    language
                        .text(
                            "检查安全软件（如 Windows Defender 拦截记录）及安装目录权限/只读属性。",
                            "Check security software logs and folder permissions or read-only attributes on the install directory.",
                        )
                        .to_owned(),
                    language
                        .text(
                            "不要擅自放宽全目录 ACL，确认拦截解除后重试安装。",
                            "Do not weaken directory ACLs indiscriminately; clear the block and retry.",
                        )
                        .to_owned(),
                ],
            ),
            39 | 112 => (
                match language {
                    Language::SimplifiedChinese => format!(
                        "更新在{stage}阶段因磁盘空间不足失败：{file}（Win32 {}）",
                        failure.win32_error
                    ),
                    _ => format!(
                        "Update failed due to insufficient disk space during {stage} for {file} (Win32 {})",
                        failure.win32_error
                    ),
                },
                vec![
                    language
                        .text(
                            "清理系统盘及安装目标盘的可用磁盘空间后重试。",
                            "Free up disk space on the installation and system drives, then retry.",
                        )
                        .to_owned(),
                ],
            ),
            _ => {
                let code_hint = match failure.exit_code {
                    61 => language.text("主程序替换/备份失败", "Main executable replacement/backup failed"),
                    62 => language.text("界面程序替换/备份失败", "Desktop UI replacement/backup failed"),
                    64 => language.text("卸载器写入失败", "Uninstaller write failed"),
                    65 => language.text("Windows 网络助手安装失败", "Windows network helper install failed"),
                    66 => language.text("安装登记写入失败", "Installer registration failed"),
                    67 => language.text("安装退出交接失败", "Installer exit handoff failed"),
                    68 => language.text("替换前写入预检失败", "Pre-replacement write preflight failed"),
                    6 => language.text("安装包解包写入失败", "Installer extraction write failed"),
                    _ => language.text("安装器写入失败", "Installer write failed"),
                };
                (
                    match language {
                        Language::SimplifiedChinese => format!(
                            "最近一次更新安装未完成（{code_hint}，阶段：{stage}，目标：{file}，退出码：{}）",
                            failure.exit_code
                        ),
                        _ => format!(
                            "Last update installation failed ({code_hint}, stage: {stage}, file: {file}, exit code: {})",
                            failure.exit_code
                        ),
                    },
                    vec![
                        language
                            .text(
                                "检查目标文件磁盘状态、安全软件拦截记录或占用进程，处理后重新安装。",
                                "Check disk health, security software logs, and file locks before retrying.",
                            )
                            .to_owned(),
                    ],
                )
            }
        };
        return (
            summary,
            Remediation {
                tier: FixTier::Manual,
                fix_id: None,
                action: ActionKind::OpenSettingsUpdates,
                action_target: None,
                summary: language
                    .text(
                        "解决文件占用、权限或空间问题后在更新设置中重试安装。",
                        "Resolve the lock, permission, or disk space issue and retry in Updates.",
                    )
                    .to_owned(),
                steps,
                command: Some("peko-cli update status".into()),
                blocked_reason: None,
            },
        );
    }

    let summary = match language {
        Language::SimplifiedChinese => {
            if record.version.is_empty() {
                "检测到最近一次更新安装失败记录。".to_owned()
            } else {
                format!("目标版本 {} 的更新安装未成功完成。", record.version)
            }
        }
        _ => {
            if record.version.is_empty() {
                "The most recent update installation recorded a failure.".to_owned()
            } else {
                format!(
                    "Update installation for version {} did not succeed.",
                    record.version
                )
            }
        }
    };
    let mut steps = vec![
        language
            .text(
                "运行 peko-cli update status 查看完整安装记录。",
                "Run peko-cli update status to inspect the recorded outcome.",
            )
            .to_owned(),
    ];
    if !record.message.is_empty() {
        steps.push(match language {
            Language::SimplifiedChinese => format!("原始记录摘要：{}", record.message),
            _ => format!("Recorded status: {}", record.message),
        });
    }
    (
        summary,
        Remediation {
            tier: FixTier::Manual,
            fix_id: None,
            action: ActionKind::OpenSettingsUpdates,
            action_target: None,
            summary: language
                .text(
                    "查看更新安装记录与诊断报告后重试更新。",
                    "Inspect the installation record and diagnostics, then retry updating.",
                )
                .to_owned(),
            steps,
            command: Some("peko-cli update status".into()),
            blocked_reason: None,
        },
    )
}

pub(super) fn startup_stage_guidance(
    stage: Option<&str>,
    explicit_timeout: bool,
    os_code: Option<i64>,
    language: Language,
) -> (String, Remediation) {
    let stage_name = stage.unwrap_or("unknown");
    let detail = match stage_name {
        "prepare" | "helper" => language.text(
            "网络助手或运行环境准备失败",
            "Failed while preparing the network helper or runtime environment",
        ),
        "tun_session" | "prepare_tun_session" => language.text(
            "TUN 会话或特权接口准备失败",
            "Failed while preparing the TUN session or privileged interface",
        ),
        "reserve_ports" | "ports" => language.text(
            "代理或控制端口预留失败（可能被其他程序占用）",
            "Failed to reserve proxy or controller ports (possible port conflict)",
        ),
        "config" | "validate_config" | "write_config" => language.text(
            "运行配置生成、校验或写入失败",
            "Failed while generating, validating, or writing the runtime configuration",
        ),
        "spawn" | "start_core" => language.text(
            "启动 Meow 内核进程失败",
            "Failed to spawn the Meow core process",
        ),
        "controller_ready" | "controller" => language.text(
            "等待内核控制接口就绪失败或超时",
            "Timed out or failed waiting for the core controller API to become ready",
        ),
        "network_restore" | "restore_network" | "proxy" => language.text(
            "启用或恢复代理/路由模式失败",
            "Failed while applying or restoring the proxy/routing mode",
        ),
        _ => language.text("内核启动阶段失败", "Core startup failed"),
    };

    let action = match stage_name {
        "tun_session" | "prepare_tun_session" => ActionKind::PrivilegedFix,
        "config" | "validate_config" | "write_config" => ActionKind::OpenGlobalOverride,
        "reserve_ports" | "ports" | "network_restore" | "restore_network" | "proxy" => {
            ActionKind::OpenSettingsNetwork
        }
        _ => ActionKind::None,
    };

    let mut steps = Vec::new();
    if explicit_timeout {
        steps.push(
            language
                .text(
                    "启动记录包含显式超时，请检查端口占用、助手响应或系统防火墙拦截。",
                    "The failure recorded an explicit timeout; inspect port conflicts, helper responsiveness, or firewall blocks.",
                )
                .to_owned(),
        );
    }
    if let Some(code) = os_code {
        steps.push(match language {
            Language::SimplifiedChinese => {
                format!("系统错误码 os_code={code}，可结合 peko-cli logs 与核心配置排查。")
            }
            _ => {
                format!(
                    "Recorded OS error code {code}; inspect peko-cli logs alongside configuration."
                )
            }
        });
    }
    steps.push(
        language
            .text(
                "运行 peko-cli diagnose --offline --output peko-diagnose.json 保存完整启动证据。",
                "Run peko-cli diagnose --offline --output peko-diagnose.json to preserve full startup evidence.",
            )
            .to_owned(),
    );

    (
        match language {
            Language::SimplifiedChinese => format!("{detail}（阶段：{stage_name}）"),
            _ => format!("{detail} (stage: {stage_name})"),
        },
        Remediation {
            tier: FixTier::Manual,
            fix_id: None,
            action,
            action_target: None,
            summary: detail.to_owned(),
            steps,
            command: Some("peko-cli logs --level error".into()),
            blocked_reason: None,
        },
    )
}
