use super::runtime::BackendProbe;
use peko_client_core::{
    api::Api,
    config::Language,
    doctor::{
        ActionKind, Category, CheckResult, DoctorOptions, EvidenceEntry, FixTier, Remediation,
        Status, rules,
    },
    probe,
};
use std::path::Path;
use std::time::{Duration, Instant};

pub(super) async fn check(
    data_root: &Path,
    probe_state: &BackendProbe,
    options: &DoctorOptions,
) -> Vec<CheckResult> {
    let language = options.language;
    if !options.runs_online() {
        return vec![
            CheckResult::skipped(
                "online.proxy_loopback",
                Category::Online,
                language.text("本地代理外网闭环", "Local proxy loopback check"),
                language.text(
                    "默认本地体检已跳过外网探测；传入 --online 可执行。",
                    "Skipped in local-only mode; pass --online to run.",
                ),
                Some("online_disabled"),
                0,
            ),
            CheckResult::skipped(
                "online.dns_compare",
                Category::Online,
                language.text("系统与内核 DNS 对照", "System vs core DNS comparison"),
                language.text(
                    "默认本地体检已跳过在线 DNS 对照；传入 --online 可执行。",
                    "Skipped in local-only mode; pass --online to run.",
                ),
                Some("online_disabled"),
                0,
            ),
            CheckResult::skipped(
                "online.dns_upstream_latency",
                Category::Online,
                language.text(
                    "DNS 上游域名延迟测试",
                    "DNS upstream hostname latency check",
                ),
                language.text(
                    "默认本地体检已跳过在线 DNS 域名测速；传入 --online 可执行。",
                    "Skipped in local-only mode; pass --online to run.",
                ),
                Some("online_disabled"),
                0,
            ),
            CheckResult::skipped(
                "online.measurements",
                Category::Online,
                language.text("最近测速摘要", "Recent speed test summary"),
                language.text(
                    "默认本地体检已跳过在线测速分析；传入 --online 可执行。",
                    "Skipped in local-only mode; pass --online to run.",
                ),
                Some("online_disabled"),
                0,
            ),
        ];
    }

    let (loopback, dns, dns_upstream, measurements) = tokio::join!(
        check_proxy_loopback(probe_state, language),
        check_dns_compare(probe_state, language),
        check_dns_upstream_latency(data_root, language),
        check_measurements(probe_state, language),
    );
    vec![loopback, dns, dns_upstream, measurements]
}

async fn check_proxy_loopback(probe_state: &BackendProbe, language: Language) -> CheckResult {
    let started = Instant::now();
    let title = language.text("本地代理外网闭环", "Local proxy loopback check");
    let Some(meta) = probe_state.meta.as_ref().filter(|m| m.running) else {
        return CheckResult::skipped(
            "online.proxy_loopback",
            Category::Online,
            title,
            language.text(
                "内核未运行，已跳过本机代理外网探测。",
                "Core is not running; skipped local proxy loopback probe.",
            ),
            Some("core_not_running"),
            started.elapsed().as_millis() as u64,
        );
    };

    let target = "https://www.cloudflare.com/cdn-cgi/trace".to_owned();
    let port = meta.settings.mixed_port;
    match tokio::time::timeout(Duration::from_secs(5), probe::website(target, port, false)).await {
        Ok(Ok(result)) => CheckResult::pass(
            "online.proxy_loopback",
            Category::Online,
            title,
            match language {
                Language::SimplifiedChinese => {
                    format!(
                        "经本机代理端口 {port} 访问探测端点成功（HTTP {} · {} ms）。",
                        result.status, result.millis
                    )
                }
                _ => format!(
                    "Loopback proxy probe via port {port} succeeded (HTTP {} · {} ms).",
                    result.status, result.millis
                ),
            },
            started.elapsed().as_millis() as u64,
        )
        .with_evidence(vec![
            EvidenceEntry::new("mixed_port", port.to_string()),
            EvidenceEntry::new("http_status", result.status.to_string()),
            EvidenceEntry::new("millis", result.millis.to_string()),
        ]),
        Ok(Err(error)) => CheckResult::issue(
            "online.proxy_loopback",
            Category::Online,
            title,
            Status::Fail,
            match language {
                Language::SimplifiedChinese => {
                    format!("经本机代理端口 {port} 发起探测失败：{error:#}")
                }
                _ => format!("Loopback proxy probe via port {port} failed: {error:#}"),
            },
            "proxy_loopback_failed",
            started.elapsed().as_millis() as u64,
        )
        .with_evidence(vec![EvidenceEntry::new("mixed_port", port.to_string())])
        .with_remediation(Remediation {
            tier: FixTier::Manual,
            fix_id: None,
            action: ActionKind::OpenNetworkTool,
            action_target: Some("0".into()),
            summary: language
                .text(
                    "使用「网络工具箱 → 网站检查」检查节点出口、DNS 与路由命中。",
                    "Use Network Tools -> Website Check to inspect outbound node, DNS, and rules.",
                )
                .to_owned(),
            steps: vec![],
            command: Some("peko-cli network check https://www.cloudflare.com/cdn-cgi/trace".into()),
            blocked_reason: None,
        }),
        Err(_) => CheckResult::issue(
            "online.proxy_loopback",
            Category::Online,
            title,
            Status::Fail,
            match language {
                Language::SimplifiedChinese => {
                    format!("经本机代理端口 {port} 发起探测超过 5 秒超时。")
                }
                _ => format!("Loopback proxy probe via port {port} timed out after 5 seconds."),
            },
            "proxy_loopback_timeout",
            started.elapsed().as_millis() as u64,
        )
        .with_evidence(vec![EvidenceEntry::new("mixed_port", port.to_string())])
        .with_remediation(Remediation {
            tier: FixTier::Manual,
            fix_id: None,
            action: ActionKind::OpenNetworkTool,
            action_target: Some("0".into()),
            summary: language
                .text(
                    "使用「网络工具箱」进一步定位握手或节点超时阶段。",
                    "Use Network Tools to isolate the DNS, TCP, TLS, or TTFB phase.",
                )
                .to_owned(),
            steps: vec![],
            command: Some("peko-cli network phase https://www.cloudflare.com/cdn-cgi/trace".into()),
            blocked_reason: None,
        }),
    }
}

async fn check_dns_compare(probe_state: &BackendProbe, language: Language) -> CheckResult {
    let started = Instant::now();
    let title = language.text("系统与内核 DNS 对照", "System vs core DNS comparison");
    // Conservative guard matching inspection.rs: when backend state is unknown or
    // unreachable, treat Claude protection as active so system DNS is never queried.
    let protected = probe_state
        .meta
        .as_ref()
        .is_none_or(|meta| meta.settings.claude_protection.is_some());

    if protected {
        let mut evidence = vec![EvidenceEntry::new("protection_restricted", "true")];
        if let Some(meta) = probe_state.meta.as_ref().filter(|m| m.running)
            && let Ok(api) = Api::new(&meta.settings)
            && let Ok(Ok(ips)) =
                tokio::time::timeout(Duration::from_secs(5), api.resolve_domain("github.com")).await
        {
            evidence.push(EvidenceEntry::new(
                "core_dns_answers",
                ips.len().to_string(),
            ));
        }
        return CheckResult::skipped(
            "online.dns_compare",
            Category::Online,
            title,
            language.text(
                "Claude 保护已启用或后台状态未知，按保护边界跳过系统 DNS 查询。",
                "Claude protection is enabled or backend state is unknown; skipped system DNS lookup.",
            ),
            Some("protection_restricted"),
            started.elapsed().as_millis() as u64,
        )
        .with_evidence(evidence);
    }

    let Some(meta) = probe_state.meta.as_ref() else {
        return CheckResult::skipped(
            "online.dns_compare",
            Category::Online,
            title,
            language.text(
                "后台未运行，已跳过 DNS 对照。",
                "Backend not running; skipped DNS comparison.",
            ),
            Some("backend_not_running"),
            started.elapsed().as_millis() as u64,
        );
    };

    let sys_fut = tokio::time::timeout(Duration::from_secs(5), probe::dns("github.com".into()));
    let core_fut = async {
        if !meta.running {
            return None;
        }
        let Ok(api) = Api::new(&meta.settings) else {
            return Some(Err(anyhow::anyhow!("invalid controller settings")));
        };
        Some(
            tokio::time::timeout(Duration::from_secs(5), api.resolve_domain("github.com"))
                .await
                .unwrap_or_else(|_| Err(anyhow::anyhow!("core DNS timed out"))),
        )
    };
    let (sys_res, core_res) = tokio::join!(sys_fut, core_fut);
    let sys_count = match sys_res {
        Ok(Ok(addrs)) => Some(addrs.len()),
        _ => None,
    };
    let mut evidence = vec![EvidenceEntry::new(
        "system_dns_answers",
        sys_count.map_or("failed".into(), |n| n.to_string()),
    )];
    if let Some(core_res) = &core_res {
        match core_res {
            Ok(addrs) => evidence.push(EvidenceEntry::new(
                "core_dns_answers",
                addrs.len().to_string(),
            )),
            Err(error) => {
                evidence.push(EvidenceEntry::new("core_dns_error", format!("{error:#}")));
                return CheckResult::issue(
                    "online.dns_compare",
                    Category::Online,
                    title,
                    Status::Fail,
                    match language {
                        Language::SimplifiedChinese => format!("内核 DNS 解析失败：{error:#}"),
                        _ => format!("Core DNS lookup failed: {error:#}"),
                    },
                    "core_dns_failed",
                    started.elapsed().as_millis() as u64,
                )
                .with_evidence(evidence)
                .with_remediation(Remediation {
                    tier: FixTier::Manual,
                    fix_id: None,
                    action: ActionKind::OpenNetworkTool,
                    action_target: Some("1".into()),
                    summary: language
                        .text(
                            "使用「网络工具箱 → DNS 查询」检查内核与系统解析结果。",
                            "Use Network Tools -> DNS Lookup to compare core and system DNS.",
                        )
                        .to_owned(),
                    steps: vec![],
                    command: Some("peko-cli network dns github.com".into()),
                    blocked_reason: None,
                });
            }
        }
    }

    CheckResult::pass(
        "online.dns_compare",
        Category::Online,
        title,
        language.text("DNS 解析检查完成。", "DNS lookup check completed."),
        started.elapsed().as_millis() as u64,
    )
    .with_evidence(evidence)
}

async fn check_dns_upstream_latency(data_root: &Path, language: Language) -> CheckResult {
    const HOST_TIMEOUT: Duration = Duration::from_secs(2);
    const SLOW_HOST_MS: u64 = 800;
    const MAX_HOSTS: usize = 24;

    let started = Instant::now();
    let title = language.text(
        "DNS 上游域名延迟测试",
        "DNS upstream hostname latency check",
    );
    let root = data_root.to_path_buf();
    let hosts_opt = tokio::task::spawn_blocking(move || {
        rules::extract_dns_hostnames_from_runtime_config(&root)
    })
    .await
    .ok()
    .flatten();

    let Some(mut hosts) = hosts_opt else {
        return CheckResult::pass(
            "online.dns_upstream_latency",
            Category::Online,
            title,
            language.text(
                "尚无运行配置文件，跳过 DNS 上游域名实测。",
                "No runtime config file yet; skipped DNS upstream hostname latency probe.",
            ),
            started.elapsed().as_millis() as u64,
        );
    };
    hosts.truncate(MAX_HOSTS);
    if hosts.is_empty() {
        return CheckResult::pass(
            "online.dns_upstream_latency",
            Category::Online,
            title,
            language.text(
                "当前配置未包含需要域名解析的 DNS 上游。",
                "Current configuration has no hostname-based DNS upstreams.",
            ),
            started.elapsed().as_millis() as u64,
        );
    }

    struct ProbeOutcome {
        host: String,
        section: String,
        elapsed_ms: u64,
        failed: Option<String>,
    }

    let mut set = tokio::task::JoinSet::new();
    for (host, section) in hosts {
        set.spawn(async move {
            let probe_started = Instant::now();
            let failed = {
                let res = tokio::time::timeout(
                    HOST_TIMEOUT,
                    tokio::net::lookup_host((host.as_str(), 443)),
                )
                .await;
                match res {
                    Ok(Ok(mut addrs)) => {
                        if addrs.next().is_some() {
                            None
                        } else {
                            Some(language.text("无解析结果", "no addresses").to_owned())
                        }
                    }
                    Ok(Err(error)) => Some(error.to_string()),
                    Err(_) => Some(
                        language
                            .text("超时 >2000 ms", "timeout >2000 ms")
                            .to_owned(),
                    ),
                }
            };
            let elapsed_ms = probe_started.elapsed().as_millis() as u64;
            ProbeOutcome {
                host,
                section,
                elapsed_ms,
                failed,
            }
        });
    }

    let mut outcomes = Vec::new();
    while let Some(res) = set.join_next().await {
        if let Ok(outcome) = res {
            outcomes.push(outcome);
        }
    }
    outcomes.sort_by(|a, b| {
        b.failed
            .is_some()
            .cmp(&a.failed.is_some())
            .then_with(|| b.elapsed_ms.cmp(&a.elapsed_ms))
    });

    let mut evidence = Vec::with_capacity(outcomes.len());
    let mut bad = Vec::new();
    for item in &outcomes {
        let value = match &item.failed {
            Some(err) => err.clone(),
            None => format!("{} ms", item.elapsed_ms),
        };
        evidence.push(EvidenceEntry::new(
            format!("{} ({})", item.host, item.section),
            value,
        ));
        if item.failed.is_some() || item.elapsed_ms >= SLOW_HOST_MS {
            bad.push(format!("{} [{}]", item.host, item.section));
        }
    }

    if !bad.is_empty() {
        let joined_zh = bad.join("、");
        let joined_en = bad.join(", ");
        return CheckResult::issue(
            "online.dns_upstream_latency",
            Category::Online,
            title,
            Status::Warn,
            match language {
                Language::SimplifiedChinese => {
                    format!(
                        "检测到 {} 个慢速或不可达 DNS 上游域名：{joined_zh}",
                        bad.len()
                    )
                }
                _ => format!(
                    "Detected {} slow or unreachable DNS upstream hostname(s): {joined_en}",
                    bad.len()
                ),
            },
            "dns_upstream_slow_or_unreachable",
            started.elapsed().as_millis() as u64,
        )
        .with_evidence(evidence)
        .with_remediation(Remediation {
            tier: FixTier::Manual,
            fix_id: None,
            action: ActionKind::OpenGlobalOverride,
            action_target: None,
            summary: language
                .text(
                    "上述域名解析超时或偏慢，建议在「全局覆写」或次订阅 DNS 配置中移除，或替换为低延迟公共/IP DNS 上游。",
                    "These DNS upstream hostnames timed out or resolved slowly. Remove or replace them via Global Override or secondary DNS settings.",
                )
                .to_owned(),
            steps: vec![
                language
                    .text(
                        "查看下方详情中每个域名的实测耗时与所属配置段（如 nameserver-policy）。",
                        "Inspect the measured latency and config section for each hostname in evidence below.",
                    )
                    .to_owned(),
                language
                    .text(
                        "在「全局覆写」移除失效 DoH 域名，或在订阅设置关闭多余次订阅 DNS 合并。",
                        "Remove unreachable DoH hostnames in Global Override or trim unused secondary DNS merges.",
                    )
                    .to_owned(),
            ],
            command: None,
            blocked_reason: None,
        });
    }

    let summary = match (language, outcomes.first()) {
        (Language::SimplifiedChinese, Some(slowest)) => format!(
            "已实测 {} 个 DNS 上游域名，全部可达（最慢：{} · {} ms）。",
            outcomes.len(),
            slowest.host,
            slowest.elapsed_ms
        ),
        (_, Some(slowest)) => format!(
            "Probed {} DNS upstream hostname(s); all reachable (slowest: {} · {} ms).",
            outcomes.len(),
            slowest.host,
            slowest.elapsed_ms
        ),
        _ => language
            .text(
                "DNS 上游域名实测完成。",
                "DNS upstream hostname probe finished.",
            )
            .to_owned(),
    };
    CheckResult::pass(
        "online.dns_upstream_latency",
        Category::Online,
        title,
        summary,
        started.elapsed().as_millis() as u64,
    )
    .with_evidence(evidence)
}

async fn check_measurements(probe_state: &BackendProbe, language: Language) -> CheckResult {
    let Some(meta) = probe_state.meta.as_ref() else {
        return CheckResult::skipped(
            "online.measurements",
            Category::Online,
            language.text("最近测速摘要", "Recent speed test summary"),
            language.text(
                "后台未运行，无法读取内存中的测速摘要。",
                "Backend is not running; cannot read in-memory speed test summary.",
            ),
            Some("backend_not_running"),
            0,
        );
    };
    rules::check_measurements(&meta.measurements, language)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn dns_upstream_latency_probe_handles_missing_and_local_config() {
        let dir = tempfile::tempdir().unwrap();
        let missing = check_dns_upstream_latency(dir.path(), Language::English).await;
        assert_eq!(missing.status, Status::Pass);

        std::fs::create_dir_all(dir.path().join("runtime")).unwrap();
        std::fs::write(
            dir.path().join("runtime/config.yaml"),
            "dns:\n  enable: true\n  nameserver: [1.1.1.1, https://localhost/dns-query]\n",
        )
        .unwrap();
        let clean = check_dns_upstream_latency(dir.path(), Language::English).await;
        assert_eq!(clean.status, Status::Pass);
    }
}
