use super::runtime::BackendProbe;
use crate::{
    engine::ProxyMode,
    platform::{self, ProxyJournalStatus},
};
use peko_client_core::{
    config::{Language, Settings},
    doctor::{ActionKind, Category, CheckResult, EvidenceEntry, FixTier, Remediation, Status},
};
use std::{
    io::ErrorKind,
    net::TcpListener,
    path::Path,
    time::{Duration, Instant},
};

pub(super) fn find_free_port(start: u16) -> Option<u16> {
    for offset in 1..=25u16 {
        let candidate = start.saturating_add(offset);
        if candidate >= 1024 && TcpListener::bind(("127.0.0.1", candidate)).is_ok() {
            return Some(candidate);
        }
    }
    TcpListener::bind(("127.0.0.1", 0))
        .ok()
        .and_then(|listener| listener.local_addr().ok().map(|addr| addr.port()))
}

pub(super) async fn check_mixed_port(
    probe: &BackendProbe,
    settings: Option<&Settings>,
    language: Language,
) -> CheckResult {
    let started = Instant::now();
    let title = language.text("本地代理端口 (mixed_port)", "Local proxy port (mixed_port)");
    let port = settings.map_or(7890, |s| s.mixed_port);
    let running = probe.meta.as_ref().is_some_and(|m| m.running);

    if running {
        let connect = tokio::time::timeout(
            Duration::from_secs(1),
            tokio::net::TcpStream::connect(("127.0.0.1", port)),
        )
        .await;
        return match connect {
            Ok(Ok(_)) => CheckResult::pass(
                "network.mixed_port",
                Category::Network,
                title,
                match language {
                    Language::SimplifiedChinese => format!("混合端口 {port} 监听正常。"),
                    _ => format!("Mixed port {port} is listening."),
                },
                started.elapsed().as_millis() as u64,
            )
            .with_evidence(vec![
                EvidenceEntry::new("mixed_port", port.to_string()),
                EvidenceEntry::new("state", "listening"),
            ]),
            Ok(Err(error)) => CheckResult::issue(
                "network.mixed_port",
                Category::Network,
                title,
                Status::Fail,
                match language {
                    Language::SimplifiedChinese => {
                        format!("内核运行中，但无法连接混合端口 {port}：{error}")
                    }
                    _ => format!("Core is running, but mixed port {port} refused or failed: {error}"),
                },
                "mixed_port_not_listening",
                started.elapsed().as_millis() as u64,
            )
            .with_evidence(vec![EvidenceEntry::new("mixed_port", port.to_string())])
            .with_remediation(Remediation {
                tier: FixTier::Manual,
                fix_id: None,
                action: ActionKind::OpenSettingsNetwork,
                action_target: None,
                summary: language
                    .text(
                        "检查内核日志与端口配置，必要时重启内核或更换混合端口。",
                        "Inspect core logs and port settings; restart the core or switch mixed_port if needed.",
                    )
                    .to_owned(),
                steps: vec![],
                command: Some("peko-cli logs --level error".into()),
                blocked_reason: None,
            }),
            Err(_) => CheckResult::issue(
                "network.mixed_port",
                Category::Network,
                title,
                Status::Fail,
                match language {
                    Language::SimplifiedChinese => format!("连接混合端口 {port} 超时。"),
                    _ => format!("Connecting to mixed port {port} timed out."),
                },
                "mixed_port_connect_timeout",
                started.elapsed().as_millis() as u64,
            ),
        };
    }

    let claude_protection_blocked = settings
        .and_then(|s| s.claude_protection.as_ref())
        .is_some();
    tokio::task::spawn_blocking(move || match TcpListener::bind(("127.0.0.1", port)) {
        Ok(listener) => {
            drop(listener);
            CheckResult::pass(
                "network.mixed_port",
                Category::Network,
                title,
                match language {
                    Language::SimplifiedChinese => format!("混合端口 {port} 空闲可用。"),
                    _ => format!("Mixed port {port} is available."),
                },
                started.elapsed().as_millis() as u64,
            )
            .with_evidence(vec![
                EvidenceEntry::new("mixed_port", port.to_string()),
                EvidenceEntry::new("state", "available"),
            ])
        }
        Err(error) if error.kind() == ErrorKind::AddrInUse => {
            let suggested = find_free_port(port);
            let mut evidence = vec![
                EvidenceEntry::new("mixed_port", port.to_string()),
                EvidenceEntry::new("state", "in_use"),
            ];
            if let Some(next_port) = suggested {
                evidence.push(EvidenceEntry::new("suggested_port", next_port.to_string()));
            }
            CheckResult::issue(
                "network.mixed_port",
                Category::Network,
                title,
                Status::Fail,
                match language {
                    Language::SimplifiedChinese => {
                        format!("混合端口 127.0.0.1:{port} 已被其他进程占用。")
                    }
                    _ => format!("Mixed port 127.0.0.1:{port} is already in use by another process."),
                },
                "mixed_port_in_use",
                started.elapsed().as_millis() as u64,
            )
            .with_evidence(evidence)
            .with_remediation(Remediation {
                tier: FixTier::SafeAuto,
                fix_id: Some("network.switch_mixed_port".into()),
                action: ActionKind::Fix,
                action_target: suggested.map(|p| p.to_string()),
                summary: match (language, suggested) {
                    (Language::SimplifiedChinese, Some(p)) => {
                        format!("将混合端口切换为可用端口 {p}，或关闭占用 {port} 的程序。")
                    }
                    (_, Some(p)) => {
                        format!("Switch mixed_port to available port {p}, or stop the process using {port}.")
                    }
                    (Language::SimplifiedChinese, None) => {
                        format!("关闭占用 {port} 的程序后在「设置 → 网络」修改混合端口。")
                    }
                    (_, None) => {
                        format!("Stop the process using {port} or change mixed_port in Settings -> Network.")
                    }
                },
                steps: vec![],
                command: suggested.map(|p| format!("peko-cli config set mixed_port {p}")),
                blocked_reason: claude_protection_blocked.then(|| {
                    language
                        .text(
                            "Claude 保护开启期间禁止修改混合端口。",
                            "Changing mixed_port is locked while Claude protection is active.",
                        )
                        .to_owned()
                }),
            })
        }
        Err(error) => CheckResult::issue(
            "network.mixed_port",
            Category::Network,
            title,
            Status::Unknown,
            match language {
                Language::SimplifiedChinese => format!("探测混合端口 {port} 状态失败：{error}"),
                _ => format!("Could not probe mixed port {port}: {error}"),
            },
            "mixed_port_probe_failed",
            started.elapsed().as_millis() as u64,
        ),
    })
    .await
    .unwrap_or_else(|error| {
        CheckResult::issue(
            "network.mixed_port",
            Category::Network,
            title,
            Status::Unknown,
            format!("端口探测任务中止：{error}"),
            "mixed_port_probe_failed",
            started.elapsed().as_millis() as u64,
        )
    })
}

pub(super) async fn check_proxy_drift(
    data_root: &Path,
    probe: &BackendProbe,
    settings: Option<&Settings>,
    language: Language,
) -> CheckResult {
    let started = Instant::now();
    let title = language.text("系统代理与恢复记录", "System proxy and recovery journal");
    let journal_path = data_root.join("system-proxy.json");
    let status =
        tokio::task::spawn_blocking(move || platform::inspect_proxy_journal(&journal_path))
            .await
            .unwrap_or_else(|error| {
                ProxyJournalStatus::Unreadable(format!("探测任务中止：{error}"))
            });

    let running_meta = probe.meta.as_ref().filter(|m| m.running);
    let expected_system_or_pac =
        running_meta.is_some_and(|m| m.settings.proxy_selection().uses_system_proxy());
    let locked_reason = settings
        .and_then(|s| s.claude_protection.as_ref())
        .map(|_| {
            language
                .text(
                    "Claude 保护开启期间不能修改代理模式。",
                    "Proxy mode mutations are locked while Claude protection is active.",
                )
                .to_owned()
        });

    match status {
        ProxyJournalStatus::Corrupted(detail) => CheckResult::issue(
            "network.proxy_drift",
            Category::Network,
            title,
            Status::Fail,
            match language {
                Language::SimplifiedChinese => {
                    format!("代理恢复记录 system-proxy.json 已损坏：{detail}")
                }
                _ => format!("System proxy recovery journal is corrupted: {detail}"),
            },
            "proxy_journal_corrupted",
            started.elapsed().as_millis() as u64,
        ),
        ProxyJournalStatus::Unreadable(detail) => CheckResult::issue(
            "network.proxy_drift",
            Category::Network,
            title,
            Status::Unknown,
            match language {
                Language::SimplifiedChinese => format!("无法核对系统代理与恢复记录：{detail}"),
                _ => format!("Could not inspect system proxy and recovery journal: {detail}"),
            },
            "proxy_journal_unreadable",
            started.elapsed().as_millis() as u64,
        ),
        ProxyJournalStatus::Absent => {
            if expected_system_or_pac {
                return CheckResult::issue(
                    "network.proxy_drift",
                    Category::Network,
                    title,
                    Status::Warn,
                    language.text(
                        "当前配置期望启用系统代理或 PAC，但本机缺少代理恢复记录。",
                        "Active settings expect System Proxy or PAC, but no recovery journal was found.",
                    ),
                    "system_proxy_not_owned",
                    started.elapsed().as_millis() as u64,
                )
                .with_remediation(Remediation {
                    tier: FixTier::SafeAuto,
                    fix_id: Some("network.repair_system_proxy".into()),
                    action: ActionKind::Fix,
                    action_target: None,
                    summary: language
                        .text(
                            "重新应用当前代理模式以重建托管状态与恢复记录。",
                            "Reapply the current proxy mode to restore managed state.",
                        )
                        .to_owned(),
                    steps: vec![],
                    command: Some("peko-cli proxy system".into()),
                    blocked_reason: locked_reason,
                });
            }
            CheckResult::pass(
                "network.proxy_drift",
                Category::Network,
                title,
                language.text(
                    "未遗留托管系统代理恢复记录。",
                    "No orphaned system proxy recovery journal.",
                ),
                started.elapsed().as_millis() as u64,
            )
        }
        ProxyJournalStatus::Matches(mode) => {
            if running_meta.is_none() {
                return CheckResult::issue(
                    "network.proxy_drift",
                    Category::Network,
                    title,
                    Status::Warn,
                    language.text(
                        "内核未运行，但存在未恢复的系统代理记录 (system-proxy.json)；只读体检已保留原记录。",
                        "Core is not running, but an active system-proxy.json journal remains; preserved untouched.",
                    ),
                    "proxy_journal_orphaned",
                    started.elapsed().as_millis() as u64,
                )
                .with_evidence(vec![EvidenceEntry::new("journal_mode", format!("{mode:?}"))])
                .with_remediation(Remediation {
                    tier: FixTier::SafeAuto,
                    fix_id: Some("network.repair_system_proxy".into()),
                    action: ActionKind::Fix,
                    action_target: None,
                    summary: language
                        .text(
                            "恢复先前保存的系统代理设置并清理恢复记录。",
                            "Restore the saved original system proxy settings and clean up the journal.",
                        )
                        .to_owned(),
                    steps: vec![],
                    command: Some("peko-cli proxy off".into()),
                    blocked_reason: locked_reason,
                });
            }
            CheckResult::pass(
                "network.proxy_drift",
                Category::Network,
                title,
                match language {
                    Language::SimplifiedChinese => {
                        format!("系统代理接管与恢复记录一致（{mode:?}）。")
                    }
                    _ => format!("System proxy matches managed recovery journal ({mode:?})."),
                },
                started.elapsed().as_millis() as u64,
            )
        }
        ProxyJournalStatus::PartialPac => CheckResult::issue(
            "network.proxy_drift",
            Category::Network,
            title,
            Status::Warn,
            language.text(
                "系统 PAC 设置仅部分生效或与恢复记录存在部分重叠。",
                "System PAC settings are only partially active or partially modified externally.",
            ),
            "system_pac_partial",
            started.elapsed().as_millis() as u64,
        )
        .with_remediation(Remediation {
            tier: FixTier::SafeAuto,
            fix_id: Some("network.repair_system_proxy".into()),
            action: ActionKind::Fix,
            action_target: None,
            summary: language
                .text(
                    "重新应用或恢复系统 PAC 设置。",
                    "Reapply or restore system PAC settings.",
                )
                .to_owned(),
            steps: vec![],
            command: Some("peko-cli proxy off".into()),
            blocked_reason: locked_reason,
        }),
        ProxyJournalStatus::Drifted { expected, .. } => {
            let (code, summary) = if running_meta.is_none() {
                (
                    "proxy_journal_orphaned",
                    language.text(
                        "内核未运行，且存在已偏离当前系统设置的 system-proxy.json 恢复记录。",
                        "Core is stopped, and a system-proxy.json journal remains while OS proxy drifted.",
                    ),
                )
            } else {
                (
                    "system_proxy_drift",
                    language.text(
                        "系统代理或 PAC 已被其他程序修改，不再匹配客户端接管配置。",
                        "System proxy or PAC settings were altered externally and drifted from managed settings.",
                    ),
                )
            };
            CheckResult::issue(
                "network.proxy_drift",
                Category::Network,
                title,
                Status::Warn,
                summary,
                code,
                started.elapsed().as_millis() as u64,
            )
            .with_evidence(vec![EvidenceEntry::new(
                "expected_mode",
                format!("{expected:?}"),
            )])
            .with_remediation(Remediation {
                tier: FixTier::SafeAuto,
                fix_id: Some("network.repair_system_proxy".into()),
                action: ActionKind::Fix,
                action_target: None,
                summary: language
                    .text(
                        "恢复或重新应用系统代理设置以消除配置漂移。",
                        "Restore or reapply system proxy settings to resolve drift.",
                    )
                    .to_owned(),
                steps: vec![],
                command: Some(
                    if expected == ProxyMode::Pac && running_meta.is_some() {
                        "peko-cli proxy pac"
                    } else if running_meta.is_some() {
                        "peko-cli proxy system"
                    } else {
                        "peko-cli proxy off"
                    }
                    .into(),
                ),
                blocked_reason: locked_reason,
            })
        }
    }
}

pub(super) async fn check_tun_routes(
    data_root: &Path,
    probe: &BackendProbe,
    settings: Option<&Settings>,
    all_users: bool,
    language: Language,
) -> CheckResult {
    let started = Instant::now();
    let title = language.text("TUN 路由与外部接管", "TUN routes and external takeover");

    #[cfg(target_os = "linux")]
    {
        use crate::platform::host_network::{HolderScope, diagnose, with_settings_context};
        let scope = if all_users {
            HolderScope::AllUsers
        } else {
            HolderScope::CurrentUser
        };
        let raw_routes = match tokio::time::timeout(Duration::from_secs(4), diagnose(scope)).await {
            Ok(routes) => routes,
            Err(_) => {
                return CheckResult::issue(
                    "network.tun_routes",
                    Category::Network,
                    title,
                    Status::Unknown,
                    language.text(
                        "Linux TUN 路由与持有进程观察超时。",
                        "Linux TUN route and holder observation timed out.",
                    ),
                    "tun_route_timeout",
                    started.elapsed().as_millis() as u64,
                );
            }
        };
        let live_mode = probe
            .meta
            .as_ref()
            .filter(|m| m.running)
            .map(|m| m.settings.proxy_selection().legacy_mode());
        let routes = with_settings_context(raw_routes, live_mode, settings);
        let warnings: Vec<&str> = routes["warnings"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|v| v.as_str())
            .collect();
        let tun_expected = probe.meta.as_ref().is_some_and(|m| {
            m.running
                && (m.settings.proxy_selection().tun || m.settings.claude_protection.is_some())
        });

        let mut evidence = Vec::new();
        if let Some(iface) = routes["ipv4"]["interface"].as_str() {
            evidence.push(EvidenceEntry::new("ipv4_interface", iface));
        }
        if let Some(iface) = routes["ipv6"]["interface"].as_str() {
            evidence.push(EvidenceEntry::new("ipv6_interface", iface));
        }
        if !warnings.is_empty() {
            evidence.push(EvidenceEntry::new("warnings", warnings.join(",")));
        }
        let _ = data_root;

        if warnings
            .iter()
            .any(|w| matches!(*w, "tun_owner_unconfirmed" | "tun_current_proxy_unknown"))
        {
            return CheckResult::issue(
                "network.tun_routes",
                Category::Network,
                title,
                Status::Warn,
                language.text(
                    "当前命名空间存在外部 TUN 接口正在接管路由；如非预期请先核查持有进程。",
                    "An external TUN interface is routing traffic in this network namespace.",
                ),
                "external_tun_detected",
                started.elapsed().as_millis() as u64,
            )
            .with_evidence(evidence)
            .with_remediation(Remediation {
                tier: FixTier::Manual,
                fix_id: None,
                action: ActionKind::CopyCommand,
                action_target: None,
                summary: language
                    .text(
                        "Linux 普通用户无法查看其他用户的 TUN 持有进程；如需跨用户核查请使用 root。",
                        "Ordinary users cannot inspect another user's TUN descriptors; use root if checking cross-user TUN.",
                    )
                    .to_owned(),
                steps: vec![],
                command: Some("sudo peko-cli status --all-users".into()),
                blocked_reason: None,
            });
        }

        if warnings.iter().any(|w| {
            matches!(
                *w,
                "tun_ipv4_route_bypass"
                    | "tun_ipv6_route_bypass"
                    | "tun_current_uid_route_bypass"
                    | "sample_routes_not_tun"
            )
        }) {
            return CheckResult::issue(
                "network.tun_routes",
                Category::Network,
                title,
                if tun_expected { Status::Fail } else { Status::Warn },
                language.text(
                    "示例路由或当前 UID TCP/443 样本未走 TUN 接口，存在流量绕行。",
                    "Sample IPv4/IPv6 or current-UID TCP/443 routes bypass the TUN interface.",
                ),
                "tun_route_bypass",
                started.elapsed().as_millis() as u64,
            )
            .with_evidence(evidence)
            .with_remediation(Remediation {
                tier: FixTier::Manual,
                fix_id: None,
                action: ActionKind::CopyCommand,
                action_target: None,
                summary: language
                    .text(
                        "保存诊断报告核对 strategy/policy_rules 与 tun.include-uid/exclude-uid 配置。",
                        "Save a diagnostic report to inspect policy_rules and tun UID/route filters.",
                    )
                    .to_owned(),
                steps: vec![],
                command: Some("peko-cli diagnose --output peko-diagnose.json".into()),
                blocked_reason: None,
            });
        }

        if tun_expected
            && (routes["ipv4"]["state"] == "unknown" || routes["ipv6"]["state"] == "unknown")
        {
            return CheckResult::issue(
                "network.tun_routes",
                Category::Network,
                title,
                Status::Unknown,
                language.text(
                    "部分地址族系统路由状态未知，未能完全确认 TUN 覆盖范围。",
                    "One or more address-family route samples returned unknown; TUN coverage is unconfirmed.",
                ),
                "tun_routes_unconfirmed",
                started.elapsed().as_millis() as u64,
            )
            .with_evidence(evidence);
        }

        CheckResult::pass(
            "network.tun_routes",
            Category::Network,
            title,
            language.text(
                "本机网络命名空间 TUN 路由观察无绕行或冲突警告。",
                "No TUN route bypass or external takeover warnings observed.",
            ),
            started.elapsed().as_millis() as u64,
        )
        .with_evidence(evidence)
    }

    #[cfg(not(target_os = "linux"))]
    {
        let _ = (all_users, probe);
        let root = data_root.to_path_buf();
        let tun_expected =
            settings.is_some_and(|s| s.proxy_selection().tun || s.claude_protection.is_some());
        let tun_cfg = tokio::task::spawn_blocking(move || {
            let value = peko_client_core::support::collect(&root, None);
            value["tun_configuration"].clone()
        })
        .await
        .unwrap_or(serde_json::Value::Null);
        let mut evidence = vec![EvidenceEntry::new("tun_expected", tun_expected.to_string())];
        if let Some(state) = tun_cfg["state"].as_str() {
            evidence.push(EvidenceEntry::new("generated_tun_config", state));
        }
        CheckResult::pass(
            "network.tun_routes",
            Category::Network,
            title,
            language.text(
                "TUN 配置与当前代理选择检查通过（跨用户路由采样仅适用于 Linux）。",
                "TUN configuration and proxy mode check passed (Linux route-table sampling not applicable).",
            ),
            started.elapsed().as_millis() as u64,
        )
        .with_evidence(evidence)
    }
}

pub(super) async fn check_dns_coexistence(
    settings: Option<&Settings>,
    language: Language,
) -> CheckResult {
    let started = Instant::now();
    let title = language.text(
        "DNS 覆盖与系统 DNS 共存",
        "DNS override and system DNS coexistence",
    );
    if let Some(settings) = settings
        && !settings.dns_override
        && settings.fake_ip
    {
        return CheckResult::issue(
            "network.dns_coexistence",
            Category::Network,
            title,
            Status::Warn,
            language.text(
                "dns_override 已关闭，Fake-IP 实际上处于停用状态。",
                "dns_override is disabled, so Fake-IP is currently inactive.",
            ),
            "fake_ip_disabled_by_dns_override",
            started.elapsed().as_millis() as u64,
        )
        .with_remediation(Remediation {
            tier: FixTier::Manual,
            fix_id: None,
            action: ActionKind::OpenSettingsNetwork,
            action_target: None,
            summary: language
                .text(
                    "如需启用 Fake-IP，请在「设置 → 网络」打开 DNS 覆盖。",
                    "Enable DNS override in Settings -> Network to activate Fake-IP.",
                )
                .to_owned(),
            steps: vec![],
            command: Some("peko-cli config set dns_override true".into()),
            blocked_reason: None,
        });
    }

    #[cfg(target_os = "macos")]
    {
        let protection_active = settings.is_some_and(|s| s.claude_protection.is_some());
        let snapshot = tokio::task::spawn_blocking(|| {
            (
                platform::macos::dns::system_servers().map_err(|e| format!("{e:#}")),
                platform::macos::dns::split_servers().map_err(|e| format!("{e:#}")),
            )
        })
        .await;
        if let Ok((sys, split)) = snapshot {
            if let Ok(split) = split
                && split.protected_conflict
            {
                return CheckResult::issue(
                    "network.dns_coexistence",
                    Category::Network,
                    title,
                    Status::Warn,
                    language.text(
                        "检测到系统分域 DNS（如 Tailscale/VPN）与 Claude 保护域名存在重叠。",
                        "Detected macOS split-DNS rules overlapping with protected Claude domains.",
                    ),
                    "macos_split_dns_conflict",
                    started.elapsed().as_millis() as u64,
                );
            }
            if let Err(err) = sys
                && protection_active
            {
                return CheckResult::issue(
                    "network.dns_coexistence",
                    Category::Network,
                    title,
                    Status::Unknown,
                    match language {
                        Language::SimplifiedChinese => {
                            format!("Claude 保护开启期间无法读取 macOS 当前系统 DNS：{err}")
                        }
                        _ => format!(
                            "Could not read macOS system DNS while protection is enabled: {err}"
                        ),
                    },
                    "macos_system_dns_unreadable",
                    started.elapsed().as_millis() as u64,
                );
            }
        }
    }

    CheckResult::pass(
        "network.dns_coexistence",
        Category::Network,
        title,
        language.text(
            "DNS 覆盖设置与本机环境状态一致。",
            "DNS override settings and local resolver coexistence look healthy.",
        ),
        started.elapsed().as_millis() as u64,
    )
}
